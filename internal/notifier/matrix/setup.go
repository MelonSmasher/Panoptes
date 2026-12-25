package matrix

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/id"
)

// SetUpCommand is the command that runs SetUp.
const SetUpCommand = "matrix-setup"

// SetUp gives the bot an identity, or signs its device with the one it has. It's for a person to
// run, once for each device of the bot, while the notifier is running or after it has run.
//
// create makes a new identity. SetUp then writes a recovery key to out, for the person to keep:
// it's stored nowhere else. Otherwise it asks for that key. Either way, it only has the keys that
// sign for as long as it takes.
//
// ask puts a question to the person and returns the answer.
func SetUp(ctx context.Context, cfg Config, create bool, ask func(question string) (string, error), out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout) // people take their time
	defer cancel()
	client, err := newClient(ctx, cfg)
	if err != nil {
		return explain(err)
	}
	orgID, err := organization(ctx, cfg.Pool)
	if err != nil {
		return explain(err)
	}
	s, err := readStore(ctx, cfg.Pool, cfg.Keys, orgID, client.UserID, client.DeviceID)
	if err != nil {
		return explain(storeProblem(err))
	}
	if s.account == nil || !s.account.Shared {
		return errors.New("the notifier hasn't signed in to Matrix with this access token yet. Start it, wait until its log says that it's connected, and run this again")
	}

	// The notifier's own store stays as it is. It finds the signatures on the homeserver.
	memory := crypto.NewMemoryStore(nil)
	memory.Account = s.account
	nop := zerolog.Nop()
	mach := crypto.NewOlmMachine(client, &nop, memory, mautrix.NewMemoryStateStore().(*mautrix.MemoryStateStore))
	if err := mach.Load(ctx); err != nil {
		return err
	}
	keys, err := client.QueryKeys(ctx, &mautrix.ReqQueryKeys{DeviceKeys: map[id.UserID]mautrix.DeviceIDList{client.UserID: {}}})
	if err != nil {
		return explain(err)
	}
	_, exists := keys.MasterKeys[client.UserID]
	switch {
	case create && exists:
		return fmt.Errorf("%s has an identity already. Run this again without --new, and enter its recovery key", client.UserID)
	case create:
		if err := newIdentity(ctx, mach, ask, out); err != nil {
			return explain(err)
		}
	case !exists:
		return fmt.Errorf("%s has no identity yet. Run this again with --new", client.UserID)
	default:
		recovery, err := ask(fmt.Sprintf("Recovery key of %s: ", client.UserID))
		if err != nil {
			return err
		}
		if err := mach.VerifyWithRecoveryKey(ctx, recovery); err != nil {
			return fmt.Errorf("that recovery key doesn't work: %w", explain(err))
		}
	}
	_, err = fmt.Fprintf(out, "The device %s of %s is signed.\n\n"+
		"Now verify the bot once in Element: open its profile, choose to verify it, and compare the emoji with\n"+
		"those in the notifier's log. Only people whom a Matrix channel allows can do that.\n", client.DeviceID, client.UserID)
	return err
}

func newIdentity(ctx context.Context, mach *crypto.OlmMachine, ask func(string) (string, error), out io.Writer) error {
	// Homeservers may want the account's password for this.
	confirm := func(ui *mautrix.RespUserInteractive) any {
		if !ui.HasSingleStageFlow(mautrix.AuthTypePassword) {
			return nil
		}
		password, err := ask(fmt.Sprintf("The homeserver wants the password of %s: ", mach.Client.UserID))
		if err != nil {
			return nil
		}
		return &mautrix.ReqUIAuthLogin{
			BaseAuthData: mautrix.BaseAuthData{Type: mautrix.AuthTypePassword, Session: ui.Session},
			Identifier:   mautrix.UserIdentifier{Type: mautrix.IdentifierTypeUser, User: mach.Client.UserID.String()}, Password: password,
		}
	}
	recovery, _, err := mach.GenerateAndUploadCrossSigningKeys(ctx, confirm, "")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "The recovery key of %s is:\n\n    %s\n\n"+
		"Keep it somewhere safe, and away from this server. You need it whenever the bot gets a new device.\n"+
		"It isn't stored here, and can't be shown again.\n\n", mach.Client.UserID, recovery); err != nil {
		return err
	}
	if err := mach.SignOwnDevice(ctx, mach.OwnIdentity()); err != nil {
		return err
	}
	return mach.SignOwnMasterKey(ctx)
}

// explain says what's wrong in words for people, with the cause behind it.
func explain(err error) error {
	f := failure(err)
	if f.Err == nil {
		return errors.New(f.Reason)
	}
	return fmt.Errorf("%s: %w", f.Reason, f.Err)
}
