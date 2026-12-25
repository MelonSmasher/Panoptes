// What the made-up devices' web pages look like. The pictures are files, because the page may only
// show images from its own server.

import camera from "./screens/camera.svg?no-inline";
import gateway from "./screens/gateway.svg?no-inline";
import hostile from "./screens/hostile.svg?no-inline";
import nasBefore from "./screens/nas-before.svg?no-inline";
import nas from "./screens/nas.svg?no-inline";
import phone from "./screens/phone.svg?no-inline";
import printer from "./screens/printer.svg?no-inline";

export interface Screen {
  url: string;
  text: string;
  /** It asks for a password. */
  login?: boolean;
}

/** A machine reads some of it wrong, as it does in real ones. */
export const screens = {
  camera: { url: camera, text: "Osprey O3\nLive view\n2026-12-22 09:41:07\nCAM 02\nSign in to change the settings" },
  gateway: { url: gateway, text: "Northgate Gateway\nUsername\nPassword\nForgot the password?", login: true },
  hostile: { url: hostile, text: "YOUR DEVICE IS LOCKED\nType your Panoptes password to unlock it\n\u202e<img src=x onerror=alert(4)>\u202c", login: true },
  nasBefore: { url: nasBefore, text: "Tamarind Station\ntank\nStorage" },
  nas: { url: nas, text: "Tamarind Station\ntank\nAccount\nPassword", login: true },
  phone: { url: phone, text: "Meridian M7\nDevice information\nNetwork\nCall history\nAccounts\nFirmware\nModel Meridian M7\nFirmware 5.9.2\nExtension 214\nRegistered Yes\nUptime 41 days" },
  printer: { url: printer, text: "Brightleaf LJ-420 Ready\nStatus\nSupplies\nBlack 82 %\nCyan 64 %\nMagenta 17 %\nYellow 71 %\nPaper trays\nTray 1 A4, plain\nTray 2 Empty\nLast jobs\ninvoice-0713.pdf, 2 pages\nlabel.pdf, 1 page\nminutes.pdf, 6 pages" },
} satisfies Record<string, Screen>;
