package matrix

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/canonicaljson"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

// This lets people verify the bot, by comparing emoji. Somebody starts that in their client, the
// two devices agree on a secret, and both show seven emoji that depend on it. The bot's are in
// the notifier's log. If they're the same, nobody sits in between, and the person says so in
// their client. That then signs the bot's identity.
//
// It only goes one way. The bot learns nothing about them, and signs nothing: it doesn't have the
// key for that. That's why it doesn't use mautrix's verificationhelper, which insists on it.
//
// It's all in https://spec.matrix.org/v1.15/client-server-api/#key-verification-framework.

const (
	// checkTimeout is how long somebody may take. The specification says 10 minutes.
	checkTimeout = 10 * time.Minute
	// maxChecks is how many can go on at the same time.
	maxChecks = 20
	// keyWait is how long the key to a message may arrive after the message.
	keyWait = 20 * time.Second

	sas          = event.VerificationMethodSAS
	agreement    = event.KeyAgreementProtocolCurve25519HKDFSHA256
	hash         = event.VerificationHashMethodSHA256
	macMethod    = event.MACMethodHKDFHMACSHA256V2
	unknownCheck = event.VerificationCancelCodeUnknownMethod
)

// The events that come after a request, by what they're called in a room.
var inRoom = []event.Type{
	event.InRoomVerificationStart, event.InRoomVerificationKey, event.InRoomVerificationMAC, event.InRoomVerificationDone, event.InRoomVerificationCancel,
}

// verification is one that's going on.
type verification struct {
	id      string    // of the transaction
	room    id.RoomID // "" if the devices talk directly
	user    id.UserID
	device  id.DeviceID
	expires time.Time

	next   string // the event that has to come next
	ours   *ecdh.PrivateKey
	theirs []byte // their public key, as it came
	secret []byte
}

func (b *bot) hearVerifications() {
	b.syncer.OnEventType(event.ToDeviceVerificationRequest, b.onVerification)
	for _, typ := range inRoom {
		direct := typ
		direct.Class = event.ToDeviceEventType
		b.syncer.OnEventType(direct, b.onVerification)
		b.syncer.OnEventType(typ, b.onVerification)
	}
	b.syncer.OnEventType(event.EventMessage, b.onVerification)
	b.syncer.OnEventType(event.EventEncrypted, func(ctx context.Context, evt *event.Event) {
		// Nobody else's messages are any of the bot's business.
		if evt.Sender != b.client.UserID && slices.Contains(b.allowed(), evt.Sender) && recent(evt) {
			go b.decrypt(ctx, evt)
		}
	})
}

func recent(evt *event.Event) bool {
	return time.Since(time.UnixMilli(evt.Timestamp)).Abs() < checkTimeout
}

// decrypt reads a message, in case it's about a verification.
func (b *bot) decrypt(ctx context.Context, evt *event.Event) {
	read := func() (*event.Event, error) {
		b.using.Lock()
		defer b.using.Unlock()
		return b.mach.DecryptMegolmEvent(ctx, evt)
	}
	plain, err := read()
	if errors.Is(err, crypto.ErrNoSessionFound) {
		content := evt.Content.AsEncrypted()
		if b.mach.WaitForSession(ctx, evt.RoomID, content.SenderKey, content.SessionID, keyWait) { //nolint:staticcheck // it's only passed on
			plain, err = read()
		}
	}
	if err != nil {
		b.log.DebugContext(ctx, "can't read a Matrix message", "event", evt.ID, "error", err)
		return
	}
	b.onVerification(ctx, plain)
}

// said is everything that the events of a verification can say.
type said struct {
	TransactionID string                     `json:"transaction_id"`
	RelatesTo     *event.RelatesTo           `json:"m.relates_to"`
	MsgType       event.MessageType          `json:"msgtype"`
	To            id.UserID                  `json:"to"`
	FromDevice    id.DeviceID                `json:"from_device"`
	Methods       []event.VerificationMethod `json:"methods"`
	Timestamp     int64                      `json:"timestamp"`

	Method     event.VerificationMethod       `json:"method"`
	Agreements []event.KeyAgreementProtocol   `json:"key_agreement_protocols"`
	Hashes     []event.VerificationHashMethod `json:"hashes"`
	MACs       []event.MACMethod              `json:"message_authentication_codes"`
	Strings    []event.SASMethod              `json:"short_authentication_string"`

	Key  string            `json:"key"`
	MAC  map[string]string `json:"mac"`
	Keys string            `json:"keys"`
	Code string            `json:"code"`
}

// onVerification takes an event further, if it's one of a verification that's going on, or if it
// asks for one. Anybody who isn't allowed to read alerts gets no answer.
func (b *bot) onVerification(ctx context.Context, evt *event.Event) {
	if evt.Sender == b.client.UserID || !slices.Contains(b.allowed(), evt.Sender) || evt.RoomID != "" && !recent(evt) {
		return
	}
	var s said
	if err := json.Unmarshal(evt.Content.VeryRaw, &s); err != nil {
		return
	}
	what := strings.TrimPrefix(evt.Type.Type, "m.key.verification.")
	transaction := s.TransactionID
	if evt.RoomID != "" {
		transaction = string(s.RelatesTo.GetReferenceID())
		if evt.Type.Type == event.EventMessage.Type {
			if s.MsgType != event.MsgVerificationRequest || s.To != b.client.UserID {
				return
			}
			what, transaction, s.Timestamp = "request", string(evt.ID), evt.Timestamp
		}
	}
	if transaction == "" {
		return
	}
	go b.answer(ctx, evt, what, transaction, s)
}

func (b *bot) answer(ctx context.Context, evt *event.Event, what, transaction string, s said) {
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	b.checking.Lock() // one event after another
	defer b.checking.Unlock()
	log := b.log.With("user", evt.Sender, "transaction", transaction)
	now := time.Now()
	for k, v := range b.checks {
		if now.After(v.expires) {
			delete(b.checks, k)
		}
	}
	v := b.checks[transaction]
	if what == "request" {
		if v != nil || len(b.checks) >= maxChecks || !slices.Contains(s.Methods, sas) || s.FromDevice == "" || now.Sub(time.UnixMilli(s.Timestamp)).Abs() > checkTimeout {
			return
		}
		v = &verification{id: transaction, room: evt.RoomID, user: evt.Sender, device: s.FromDevice, expires: now.Add(checkTimeout), next: "start"}
		_, ok, err := b.identity(ctx)
		if !ok && err == nil {
			// It may have been set up just now.
			if err = b.fetch(ctx, []id.UserID{b.client.UserID}); err == nil {
				_, ok, err = b.identity(ctx)
			}
		}
		if !ok {
			log.WarnContext(ctx, "somebody wants to verify the bot, but it has no identity yet. Set it up first", "command", "panoptes "+SetUpCommand, "error", err)
			b.cancel(ctx, v, event.VerificationCancelCodeUser, "the bot has no identity to verify yet")
			return
		}
		if err := b.tell(ctx, v, "ready", map[string]any{"from_device": b.client.DeviceID, "methods": []event.VerificationMethod{sas}}); err != nil {
			log.WarnContext(ctx, "couldn't answer somebody who wants to verify the bot", "error", err)
			return
		}
		b.checks[transaction] = v
		return
	}
	// In a room, everybody hears everybody else's.
	if v == nil || v.user != evt.Sender || v.room != evt.RoomID {
		return
	}
	switch what {
	case "cancel":
		log.WarnContext(ctx, "verifying the bot was called off", "code", s.Code)
		delete(b.checks, transaction)
		return
	}
	var err error
	if what != v.next {
		err = fmt.Errorf("a %s came instead of a %s", what, v.next)
		b.cancel(ctx, v, event.VerificationCancelCodeUnexpectedMessage, err.Error())
	} else {
		switch what {
		case "start":
			err = b.onStart(ctx, v, s, evt.Content.VeryRaw)
		case "key":
			err = b.onKey(ctx, v, s)
		case "mac":
			err = b.onMAC(ctx, v, s)
		case "done":
			delete(b.checks, transaction)
			if err = b.tell(ctx, v, "done", map[string]any{}); err == nil {
				log.InfoContext(ctx, "the bot was verified on Matrix")
			}
		}
	}
	if err != nil {
		log.WarnContext(ctx, "verifying the bot failed", "error", err)
		delete(b.checks, transaction)
	}
}

// tell sends the next event of a verification.
func (b *bot) tell(ctx context.Context, v *verification, what string, content map[string]any) error {
	name := "m.key.verification." + what
	if v.room == "" {
		content["transaction_id"] = v.id
		_, err := b.client.SendToDevice(ctx, event.Type{Type: name, Class: event.ToDeviceEventType}, &mautrix.ReqSendToDevice{
			Messages: map[id.UserID]map[id.DeviceID]*event.Content{v.user: {v.device: {Raw: content}}},
		})
		return err
	}
	relation := &event.RelatesTo{Type: event.RelReference, EventID: id.EventID(v.id)}
	content["m.relates_to"] = relation
	typ := event.Type{Type: name, Class: event.MessageEventType}
	transactionID := transaction(v.id, name)
	if err := b.encrypted(ctx, v.room); err != nil {
		if failure(err).Down {
			return err
		}
		// A room for two may do without. What's said here is no secret.
		_, err := b.client.SendMessageEvent(ctx, v.room, typ, content, mautrix.ReqSendEvent{TransactionID: transactionID, DontEncrypt: true})
		return err
	}
	return b.send(ctx, v.room, b.readersIn(v), typ, related{content, relation}, transactionID)
}

// related has mautrix put the relation outside of what it encrypts, where servers look for it.
type related struct {
	content  map[string]any
	relation *event.RelatesTo
}

func (r related) MarshalJSON() ([]byte, error)           { return json.Marshal(r.content) }
func (r related) GetRelatesTo() *event.RelatesTo         { return r.relation }
func (r related) OptionalGetRelatesTo() *event.RelatesTo { return r.relation }
func (r related) SetRelatesTo(*event.RelatesTo)          {}

// readersIn returns who can read the answers. If the room gets alerts, they're the same people
// as for those, so that there's no need for another key.
func (b *bot) readersIn(v *verification) []id.UserID {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.channels {
		if slices.Contains(c.Matrix.Rooms, string(v.room)) && slices.Contains(c.Matrix.AllowedUsers, string(v.user)) {
			return readers(c)
		}
	}
	return []id.UserID{v.user}
}

// cancel calls a verification off.
func (b *bot) cancel(ctx context.Context, v *verification, code event.VerificationCancelCode, reason string) {
	if err := b.tell(ctx, v, "cancel", map[string]any{"code": code, "reason": reason}); err != nil {
		b.log.WarnContext(ctx, "couldn't call off a verification", "user", v.user, "error", err)
	}
}

func (b *bot) onStart(ctx context.Context, v *verification, s said, raw []byte) error {
	emoji := slices.Contains(s.Strings, event.SASMethodEmoji)
	if s.Method != sas || s.FromDevice != v.device || !slices.Contains(s.Agreements, agreement) || !slices.Contains(s.Hashes, hash) ||
		!slices.Contains(s.MACs, macMethod) || !emoji && !slices.Contains(s.Strings, event.SASMethodDecimal) {
		b.cancel(ctx, v, unknownCheck, "the bot only knows the current way to compare emoji or numbers")
		return errors.New("their client verifies in a way that the bot doesn't know")
	}
	var err error
	if v.ours, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return err
	}
	// This holds the bot to a key before it has seen theirs. So it can't try many until the
	// emoji match, and neither can anybody in between.
	start := jsontext.Value(slices.Clone(raw))
	if err := canonicaljson.Canonicalize(&start); err != nil {
		return err
	}
	commitment := sha256.Sum256(append([]byte(encode(v.ours.PublicKey().Bytes())), start...))
	strings := []event.SASMethod{}
	for _, m := range []event.SASMethod{event.SASMethodDecimal, event.SASMethodEmoji} {
		if slices.Contains(s.Strings, m) {
			strings = append(strings, m)
		}
	}
	v.next = "key"
	return b.tell(ctx, v, "accept", map[string]any{
		"method": sas, "key_agreement_protocol": agreement, "hash": hash, "message_authentication_code": macMethod,
		"short_authentication_string": strings, "commitment": encode(commitment[:]),
	})
}

func (b *bot) onKey(ctx context.Context, v *verification, s said) error {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s.Key, "="))
	if err != nil {
		return err
	}
	theirs, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return err
	}
	if v.secret, err = v.ours.ECDH(theirs); err != nil {
		return err
	}
	v.theirs = raw
	if err := b.tell(ctx, v, "key", map[string]any{"key": encode(v.ours.PublicKey().Bytes())}); err != nil {
		return err
	}

	code, err := hkdf.Key(sha256.New, v.secret, nil, strings.Join([]string{
		"MATRIX_KEY_VERIFICATION_SAS", string(v.user), string(v.device), encode(v.theirs),
		string(b.client.UserID), string(b.client.DeviceID), encode(v.ours.PublicKey().Bytes()), v.id,
	}, "|"), 6)
	if err != nil {
		return err
	}
	emoji, numbers := codes(code)
	b.log.InfoContext(ctx, "somebody is verifying the bot on Matrix. If this is what their client shows, they can confirm it there",
		"user", v.user, "emoji", emoji, "numbers", numbers)

	v.next = "mac"
	return nil
}

// onMAC hears that they have confirmed. The code shows that it was with the same secret. Then the
// bot says which keys are its own, with a code like that.
func (b *bot) onMAC(ctx context.Context, v *verification, s said) error {
	list := []string{}
	for name := range s.MAC {
		list = append(list, name)
	}
	slices.Sort(list)
	want, err := v.mac(v.user, v.device, b.client.UserID, b.client.DeviceID, "KEY_IDS", strings.Join(list, ","))
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(strings.TrimRight(s.Keys, "=")), []byte(want)) {
		b.cancel(ctx, v, event.VerificationCancelCodeKeyMismatch, "the codes don't match")
		return errors.New("the codes don't match: there may be somebody in between")
	}

	keys := map[string]string{"ed25519:" + string(b.client.DeviceID): string(b.mach.GetAccount().SigningKey())}
	master, ok, err := b.identity(ctx)
	if err != nil {
		return err
	}
	if ok {
		keys["ed25519:"+string(master)] = string(master)
	}
	macs, list := map[string]string{}, []string{}
	for name, k := range keys {
		if macs[name], err = v.mac(b.client.UserID, b.client.DeviceID, v.user, v.device, name, k); err != nil {
			return err
		}
		list = append(list, name)
	}
	slices.Sort(list)
	all, err := v.mac(b.client.UserID, b.client.DeviceID, v.user, v.device, "KEY_IDS", strings.Join(list, ","))
	if err != nil {
		return err
	}
	v.next = "done"
	return b.tell(ctx, v, "mac", map[string]any{"mac": macs, "keys": all})
}

// mac is the code that goes with a key, from one device to another.
func (v *verification) mac(fromUser id.UserID, fromDevice id.DeviceID, toUser id.UserID, toDevice id.DeviceID, name, value string) (string, error) {
	k, err := hkdf.Key(sha256.New, v.secret, nil, "MATRIX_KEY_VERIFICATION_MAC"+string(fromUser)+string(fromDevice)+string(toUser)+string(toDevice)+v.id+name, sha256.Size)
	if err != nil {
		return "", err
	}
	h := hmac.New(sha256.New, k)
	h.Write([]byte(value))
	return encode(h.Sum(nil)), nil
}

func encode(raw []byte) string { return base64.RawStdEncoding.EncodeToString(raw) }

// codes returns what a client shows for the six bytes that both sides have come to: seven
// emoji, or three numbers.
func codes(code []byte) (emoji, numbers string) {
	var all uint64
	for _, c := range code {
		all = all<<8 | uint64(c)
	}
	var list []string
	for i := range 7 {
		list = append(list, emojis[all>>(42-6*i)&63])
	}
	var three bytes.Buffer
	for i := range 3 {
		if i > 0 {
			three.WriteByte(' ')
		}
		fmt.Fprint(&three, all>>(35-13*i)&8191+1000)
	}
	return strings.Join(list, ", "), three.String()
}

// emojis are the ones of the specification, in its order.
var emojis = [64]string{
	"🐶 Dog", "🐱 Cat", "🦁 Lion", "🐎 Horse", "🦄 Unicorn", "🐷 Pig", "🐘 Elephant", "🐰 Rabbit",
	"🐼 Panda", "🐓 Rooster", "🐧 Penguin", "🐢 Turtle", "🐟 Fish", "🐙 Octopus", "🦋 Butterfly", "🌷 Flower",
	"🌳 Tree", "🌵 Cactus", "🍄 Mushroom", "🌏 Globe", "🌙 Moon", "☁️ Cloud", "🔥 Fire", "🍌 Banana",
	"🍎 Apple", "🍓 Strawberry", "🌽 Corn", "🍕 Pizza", "🎂 Cake", "❤️ Heart", "😀 Smiley", "🤖 Robot",
	"🎩 Hat", "👓 Glasses", "🔧 Spanner", "🎅 Santa", "👍 Thumbs Up", "☂️ Umbrella", "⌛ Hourglass", "⏰ Clock",
	"🎁 Gift", "💡 Light Bulb", "📕 Book", "✏️ Pencil", "📎 Paperclip", "✂️ Scissors", "🔒 Lock", "🔑 Key",
	"🔨 Hammer", "☎️ Telephone", "🏁 Flag", "🚂 Train", "🚲 Bicycle", "✈️ Aeroplane", "🚀 Rocket", "🏆 Trophy",
	"⚽ Ball", "🎸 Guitar", "🎺 Trumpet", "🔔 Bell", "⚓ Anchor", "🎧 Headphones", "📁 Folder", "📌 Pin",
}
