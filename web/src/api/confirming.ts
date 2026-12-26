import { Code, ConnectError, type Transport } from "@connectrpc/connect";
import { ConfirmationNeeded_With, ConfirmationNeededSchema } from "../gen/panoptes/api/v1/session_pb";
import { describeError } from "./errors";

/** Why somebody has to confirm who they are, and how they can. */
export interface Question {
  /** A sentence with what can come of it. */
  why: string;
  with: "password" | "provider" | "directory";
  /** What happens once they have confirmed it: what a button says, and what to say to somebody who has no button for it. */
  act: string;
  then: string;
}

/** Asks whoever is there. True means that they have confirmed it, and undefined that nobody could be asked. */
export type Ask = (question: Question) => Promise<boolean | undefined>;

const account = "Whoever has that account can sign in after you've signed out";
const alerts = "Whoever is at the other end gets your alerts from then on";
const directory = "Whoever runs the servers that are entered here gets the password or the secret, and can read it";
const computers = "The login goes to the servers of this directory once a day, and whoever runs them can read it";
const worker = "Whoever has this token can run a worker, which connects to the devices on your networks";

const login = "The eye that reads a switch gets its login, and sends it to whoever is at that address";

const single = "The eye sends this login to whoever is at that address";

const looking = "The login of a switch isn't sent while two devices have its address, and is sent again once nobody looks there as before";
const settling = "The login of a switch isn't sent while two devices have its address, and once they're one, its eye sends it there again";

/** What can come of a call, which somebody has to know before they go on, and what it does then. */
const calls: Record<string, [why: string, act: string, then: string]> = {
  CreateEnrollmentToken: ["An eye that signs up with this token gets the logins of the switches that it reads", "Make the token", "the token is made"],
  CreateWorker: [worker, "Add the worker", "the worker is added"],
  CreateWorkerToken: [worker, "Make the token", "the token is made"],
  CreateLookupKey: ["A lookup key goes on working after you've signed out, for anybody who has it", "Create the key", "the key is created"],
  CreateSignInServer: ["Whoever has the key can send sign-ins for this server", "Create the key", "the key is created"],
  RevokeSignInServer: ["Removing the server permanently deletes its sign-ins", "Remove the server", "the server is removed"],
  CreateLeaseServer: ["Whoever has the key can name devices for this server", "Create the key", "the key is created"],
  DeleteLeaseServer: ["Its leases go then, and the names that only it gave move to the history", "Delete the server", "the server is deleted"],
  CreateScriptKey: ["A script key goes on working after you've signed out, for anybody who has it", "Create the key", "the key is created"],
  WakeScriptKey: ["Whoever has this key can use it from then on", "Wake the key", "the key is awake"],
  CreateInfrastructureDevice: [login, "Add the gear", "the gear is added"],
  UpdateInfrastructureDevice: [login, "Save", "the gear is saved"],
  ApproveInfrastructureMac: [login, "Approve new MAC", "the new MAC is approved"],
  MarkInfrastructureDeviceReplaced: [login, "It was replaced", "it's read again"],
  BringInfrastructureDeviceBack: ["Something else can have its address by now, and an eye sends its login there", "Bring it back", "it's back in service"],
  ReadGearOverV2C: ["The community string then goes to each of these devices, and anybody on the way can read it", "Read them over SNMPv2c", "they're read from now on"],
  UpdateSnmpLogin: ["Whatever is entered here goes to every device that takes this login, now or later", "Save the login", "the login is saved"],
  PutSnmpLoginsTogether: ["Whatever anybody enters for this login later goes to the address of each of these switches", "Make it one login", "they share one login"],
  UpdateSingleSnmpLogin: ["Whatever is entered here goes to every device that takes this login, now or later", "Save the login", "the login is saved"],
  TestSingleSnmp: [single, "Test it", "it's tested"],
  SaveSingleSnmp: [single, "Save it", "it's saved"],
  CreateUser: [account, "Add the user", "the user is added"],
  SetUserRole: ["They keep these rights after you've signed out", "Change the role", "the role is changed"],
  LetIn: [account, "Let them in", "they're let in"],
  ResetPassword: [account, "Reset the password", "the password is reset"],
  RemoveLink: [account, "Give them this password", "they have this password"],
  EnableUser: [account, "Enable the account", "the account is enabled"],
  RemoveUser: ["Nobody can bring a removed user back", "Remove the user", "the user is removed"],
  ConfirmLink: ["Whoever is that at the provider gets into your account from then on, and your password is gone", "Link my account", "your account is linked"],
  CreateSignInDraft: [directory, "Save the draft", "the draft is saved"],
  UpdateSignInDraft: [directory, "Save the draft", "the draft is saved"],
  TurnOnDirectory: ["From then on, whoever the directory or the provider lets in can come here", "Turn it on", "it's on"],
  EditDirectory: ["This is about how people sign in", "Begin the draft", "there's a draft"],
  DeleteSignInDraft: ["This is about how people sign in", "Delete the draft", "the draft is deleted"],
  TestSignInDraft: [directory, "Test it", "it's tested"],
  StartSignInTest: ["This is about how people sign in", "Go on with the test", "you can sign in there"],
  CreateDirectoryComputerSource: [computers, "Save the directory", "the directory is saved"],
  UpdateDirectoryComputerSource: [computers, "Save the directory", "the directory is saved"],
  TurnOnDirectoryComputerSource: [computers, "Turn it on", "it's on"],
  DeleteDirectoryComputerSource: ["The list of its computers goes with it", "Delete the directory", "the directory is deleted"],
  DeleteDevice: ["Nobody can bring a deleted device back", "Delete the device", "the device is deleted"],
  CreateChannel: [alerts, "Add the channel", "the channel is added"],
  UpdateChannel: [alerts, "Save the channel", "the channel is saved"],
  StartAskingManagementNetwork: ["Every address in that network then gets a packet once a day", "Start asking", "its eyes ask there"],
  ReadGear: ["The network's login then goes to this gear, and to gear that turns up there later", "Read them", "they're read from now on"],
  CreateRange: [looking, "Add the range", "the range is added"],
  UpdateRange: [looking, "Save the range", "the range is saved"],
  DeleteRange: [looking, "Delete the range", "the range is deleted"],
  RevokeEye: [looking, "Revoke the eye", "the eye is revoked"],
  MergeDevices: [settling, "Make them one device", "they're one device"],
  AllowVncPictures: ["A picture shows what's on the screen at that moment, which can be a password, and it's taken again each day", "Allow pictures", "pictures of this screen are allowed"],
  AllowCameraPictures: ["Panoptes takes one picture a day until somebody stops it", "Allow pictures", "pictures of this camera are allowed"],
  UpdatePictureSettings: ["Panoptes takes one picture a day of each camera until somebody stops it", "Allow pictures", "pictures of cameras are allowed"],
  UndoDecision: [settling, "Undo it", "it's undone"],
};

function questionIn(err: unknown, method: string): Question | undefined {
  const [needed] = ConnectError.from(err).findDetails(ConfirmationNeededSchema);
  if (!needed) return undefined;
  const how = needed.with === ConfirmationNeeded_With.PROVIDER ? "provider" : needed.with === ConfirmationNeeded_With.DIRECTORY ? "directory" : "password";
  // For a call that's not in the list, the server's own words name it.
  if (!Object.hasOwn(calls, method)) return { with: how, why: describeError(err).detail, act: "Go on", then: "this goes on" };
  const [why, act, then] = calls[method]!;
  return { with: how, why: `${why}, so this takes ${how === "provider" ? "a fresh sign-in" : "your password once more"}.`, act, then };
}

/**
 * Some calls only work for somebody who has just confirmed who they are. This asks them, and makes the
 * same call again, so that no page has to know which calls those are, and nobody loses what they typed.
 * It goes around all of a call, because the time that one may take would run out while somebody thinks.
 */
export function confirming(transport: Transport, ask: Ask): Transport {
  return {
    stream: (...call) => transport.stream(...call),
    async unary(...call) {
      try {
        return await transport.unary(...call);
      } catch (err) {
        const question = questionIn(err, call[0].name);
        const answer = question && (await ask(question));
        if (answer === undefined) throw err;
        if (!answer) throw new ConnectError("you didn't confirm who you are", Code.Canceled);
        return transport.unary(...call);
      }
    },
  };
}

/** Brings the calls together with whatever asks on the page. */
export function questions(): { ask: Ask; onQuestion(ask: Ask): () => void } {
  let asks: Ask | undefined;
  return {
    ask: async (question) => asks?.(question),
    onQuestion(ask) {
      asks = ask;
      return () => {
        if (asks === ask) asks = undefined;
      };
    },
  };
}
