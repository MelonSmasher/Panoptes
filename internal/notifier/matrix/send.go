package matrix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// maxMessage is how long a message may be before it's encrypted. An event on Matrix can have
// 64 KiB, and encryption makes it a third longer.
const maxMessage = 40 << 10

// Send delivers an alert to one of a channel's rooms. The error is a Failure.
func (c *Client) Send(ctx context.Context, ch *channel.Channel, room string, a *alert.Alert) (code int, err error) {
	b, problem := c.current()
	if b == nil {
		p := *problem
		return p.Code, &p
	}
	content, err := message(a)
	if err != nil {
		return 0, &outbound.Failure{Reason: "the alert can't be written as a message", Permanent: true, Err: err}
	}
	if err := b.send(ctx, id.RoomID(room), readers(ch), event.EventMessage, content, transaction(a.ID, room)); err != nil {
		f := failure(err)
		return f.Code, f
	}
	return status, nil
}

// transaction is what the homeserver recognizes a repeated message by. Some look at nothing
// else, so it's different for each room.
func transaction(alertID, room string) string {
	sum := sha256.Sum256([]byte(room))
	return alertID + "." + hex.EncodeToString(sum[:8])
}

// message writes an alert as a message. It mentions nobody.
func message(a *alert.Alert) (*event.MessageEventContent, error) {
	for limit := 12 << 10; ; limit /= 2 {
		m := &event.MessageEventContent{
			MsgType: event.MsgText, Body: a.Plain(limit), Format: event.FormatHTML, FormattedBody: a.HTML(limit), Mentions: &event.Mentions{},
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		if len(raw) <= maxMessage {
			return m, nil
		}
		if limit < 1<<10 {
			return nil, errors.New("matrix: the message is too long")
		}
	}
}

// send encrypts something for those of the readers who are in the room, and sends it.
func (b *bot) send(ctx context.Context, room id.RoomID, readers []id.UserID, typ event.Type, content any, transactionID string) error {
	b.using.Lock()
	defer b.using.Unlock()
	members, err := b.members(ctx, room)
	if err != nil {
		return err
	}
	if err := b.encrypted(ctx, room); err != nil {
		return err
	}
	readers = slices.DeleteFunc(slices.Clone(readers), func(u id.UserID) bool { return u == b.client.UserID || !slices.Contains(members, u) })
	if err := b.track(ctx, readers); err != nil {
		return err
	}
	var devices []string
	for _, u := range readers {
		devices = append(devices, b.trusted(ctx, u)...)
	}
	slices.Sort(devices)
	devices = slices.Compact(devices)
	if len(devices) == 0 {
		return &outbound.Failure{Reason: fmt.Sprintf("nobody in the room %s may read the alerts, or none of them has a verified device", room)}
	}

	current, err := b.store.GetOutboundGroupSession(ctx, room)
	if err != nil {
		return err
	}
	if had := b.store.audience(room); current != nil && (had.Session != current.ID() || !slices.Equal(had.Devices, devices)) {
		if err := b.store.RemoveOutboundGroupSession(ctx, room); err != nil {
			return err
		}
	}
	encrypted, err := b.mach.EncryptMegolmEvent(ctx, room, typ, content)
	if crypto.IsShareError(err) {
		if err := b.share(ctx, room, readers, devices); err != nil {
			return err
		}
		encrypted, err = b.mach.EncryptMegolmEvent(ctx, room, typ, content)
	}
	if err != nil {
		return fmt.Errorf("matrix: encrypting a message: %w", err)
	}
	_, err = b.client.SendMessageEvent(ctx, room, event.EventEncrypted, encrypted, mautrix.ReqSendEvent{TransactionID: transactionID, DontEncrypt: true})
	return err
}

// share makes a new key for a room, and gives it to these devices. It remembers which of them
// really got it. If some didn't, there's another new key with the next message.
func (b *bot) share(ctx context.Context, room id.RoomID, readers []id.UserID, devices []string) error {
	if err := b.mach.ShareGroupSession(ctx, room, readers); err != nil {
		return fmt.Errorf("matrix: sharing a key: %w", err)
	}
	session, err := b.store.GetOutboundGroupSession(ctx, room)
	if err != nil || session == nil {
		return fmt.Errorf("matrix: the key that was just shared is gone: %w", err)
	}
	got := audience{Session: session.ID()}
	for _, d := range devices {
		user, rest, _ := strings.Cut(d, " ")
		device, _, _ := strings.Cut(rest, " ")
		if session.Users[crypto.UserDevice{UserID: id.UserID(user), DeviceID: id.DeviceID(device)}] == crypto.OGSAlreadyShared {
			got.Devices = append(got.Devices, d)
		}
	}
	if len(got.Devices) == 0 {
		return &outbound.Failure{Reason: "none of the devices that may read the alerts could be given a key"}
	}
	return b.store.setAudience(ctx, room, got)
}

// members returns who's in a room. If the bot isn't, but was invited, it joins first.
func (b *bot) members(ctx context.Context, room id.RoomID) ([]id.UserID, error) {
	for again := false; ; again = true {
		resp, err := b.client.JoinedMembers(ctx, room)
		if err == nil {
			var users []id.UserID
			for u := range resp.Joined {
				users = append(users, u)
			}
			slices.Sort(users)
			return users, nil
		}
		if !errors.Is(err, mautrix.MForbidden) && !errors.Is(err, mautrix.MNotFound) {
			return nil, err
		}
		if again || !b.accept(ctx, room) {
			f := failure(err)
			f.Reason = fmt.Sprintf("the bot isn't in the room. Somebody who's allowed to read the alerts has to invite %s", b.client.UserID)
			return nil, f
		}
	}
}

// encrypted returns an error unless messages in the room have to be encrypted.
func (b *bot) encrypted(ctx context.Context, room id.RoomID) error {
	var content event.EncryptionEventContent
	err := b.client.StateEvent(ctx, room, event.StateEncryption, "", &content)
	if err != nil && !errors.Is(err, mautrix.MNotFound) {
		return err
	}
	if err != nil || content.Algorithm != id.AlgorithmMegolmV1 {
		return &outbound.Failure{
			Reason: "the room isn't encrypted, so nothing is sent there. Turn on encryption in its settings", Permanent: true, Err: err,
		}
	}
	return nil
}

// track makes sure that the devices of these users are known. The caller has the machine.
func (b *bot) track(ctx context.Context, users []id.UserID) error {
	known, err := b.store.FilterTrackedUsers(ctx, users)
	if err != nil {
		return err
	}
	missing := slices.DeleteFunc(slices.Clone(users), func(u id.UserID) bool { return slices.Contains(known, u) })
	if len(missing) == 0 {
		return nil
	}
	_, err = b.mach.FetchKeys(ctx, missing, true)
	return err
}

// trustedNow is trusted, for whoever doesn't have the machine.
func (b *bot) trustedNow(ctx context.Context, user id.UserID) []string {
	b.using.Lock()
	defer b.using.Unlock()
	return b.trusted(ctx, user)
}

// trusted returns those of a user's devices that get keys, each as in an audience. The caller
// has the machine.
func (b *bot) trusted(ctx context.Context, user id.UserID) (list []string) {
	devices, err := b.store.GetDevices(ctx, user)
	if err != nil {
		return nil
	}
	for _, d := range devices {
		if trust, err := b.mach.ResolveTrustContext(ctx, d); err == nil && trust >= b.mach.SendKeysMinTrust {
			list = append(list, key(string(user), string(d.DeviceID), string(d.IdentityKey)))
		}
	}
	return list
}
