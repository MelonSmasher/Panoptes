import { visible } from "../../../text/untrusted";
import type { HitFacts } from "../data/types";
import { isMachine } from "./virtual";
import "./parts.css";

/**
 * Our own symbols for kinds of devices, on a grid of 20 by 20. They're cut from plates, like the ports: solid, with
 * holes for what makes the thing what it is. Nobody else's logos are in here.
 */
const shapes = {
  computer: "M3 3H17V13H3ZM5 5V11H15V5ZM1 15H19V17H1Z",
  board: "M1 3H16V5H19V9H16V11H19V15H16V17H1ZM3 5V7H4V5ZM5 5V7H6V5ZM7 5V7H8V5ZM9 5V7H10V5ZM11 5V7H12V5ZM13 5V7H14V5ZM4 10V15H9V10Z",
  // A computer that's inside of another one.
  virtual: "M1 2H19V15H1ZM3 4V13H17V4ZM6 6H14V11H6ZM1 17H19V19H1Z",
  phone: "M6 1H14V19H6ZM8 3V15H12V3ZM9 16V18H11V16Z",
  tablet: "M3 1H17V19H3ZM5 3V15H15V3ZM9 16V18H11V16Z",
  watch: "M7 1H13V4H7ZM4 5H16V15H4ZM6 7V13H14V7ZM7 16H13V19H7Z",
  switch: "M1 5H19V15H1ZM3 7V9H5V7ZM6 7V9H8V7ZM9 7V9H11V7ZM12 7V9H14V7ZM3 11V13H5V11ZM6 11V13H8V11ZM9 11V13H11V11ZM12 11V13H14V11ZM15 7V13H17V7Z",
  router: "M1 2H19V18H1ZM4 6V8H12V10L16 7L12 4V6ZM16 12V14H8V16L4 13L8 10V12Z",
  home: "M1 10H19V17H1ZM3 2H5V9H3ZM15 2H17V9H15ZM4 12V15H6V12ZM8 12V15H10V12Z",
  firewall: "M1 2H9V6H1ZM11 2H19V6H11ZM1 8H5V12H1ZM7 8H13V12H7ZM15 8H19V12H15ZM1 14H9V18H1ZM11 14H19V18H11Z",
  accessPoint: "M8 14H12V18H8ZM10 7L16 13L14 15L10 11L6 15L4 13ZM10 1L19 10L17 12L10 5L3 12L1 10Z",
  camera: "M1 5H13V15H1ZM14 8L19 5V15L14 12ZM3 7V9H5V7Z",
  printer: "M5 1H15V5H5ZM1 6H19V15H16V11H4V15H1ZM6 13H14V19H6Z",
  maker: "M1 1H19V19H1ZM3 3V16H17V3ZM8 3H12V6H11V8H9V6H8ZM5 14V12H7V10H13V12H15V14H15V16H5Z",
  screen: "M1 3H19V14H1ZM8 5V12L13 8.5ZM4 16H16V18H4Z",
  console: "M4 5H16L19 15H14L12 12H8L6 15H1ZM5 7V9H7V7ZM13 7V9H15V7Z",
  plug: "M6 1H8V6H6ZM12 1H14V6H12ZM3 7H17V11L13 15H7L3 11ZM9 16H11V19H9Z",
  storage: "M2 2H18V9H2ZM2 11H18V18H2ZM4 5V7H11V5ZM14 5V7H16V5ZM4 14V16H11V14ZM14 14V16H16V14Z",
  deskPhone: "M1 2H19V8H15V6H5V8H1ZM4 9H16V18H4ZM6 11V13H8V11ZM9 11V13H11V11ZM12 11V13H14V11ZM6 14V16H8V14ZM9 14V16H11V14ZM12 14V16H14V14Z",
  power: "M11 1L3 11H9L7 19L17 8H11Z",
  other: "M3 3H17V17H3ZM7 7V13H13V7Z",
};

const byType: Record<string, keyof typeof shapes> = {
  "general purpose": "computer", terminal: "computer", phone: "phone", PDA: "tablet", switch: "switch", hub: "switch", bridge: "switch", router: "router", "load balancer": "router", "proxy server": "router",
  "broadband router": "home", firewall: "firewall", WAP: "accessPoint", webcam: "camera", printer: "printer", "3D printer": "maker", "print server": "printer", "media device": "screen", "game console": "console", specialized: "plug",
  "storage-misc": "storage", "VoIP phone": "deskPhone", "VoIP adapter": "deskPhone", PBX: "deskPhone", "telecom-misc": "deskPhone", "power-device": "power",
};

/** Small boards that are a computer, or part of something that somebody built. */
const boards = /^Raspberry Pi\b/;

/** Some systems say more than the type. */
const bySystem: Record<string, keyof typeof shapes> = { watchos: "watch", ipados: "tablet", macos: "computer" };

/** A device at a glance: solid if it's here, and an outline if it isn't. The words beside it or its title say what it is. */
export function Symbol({ type, facts: { model, system, virtual }, here, label }: { type?: string; facts: HitFacts; here: boolean; label: string }) {
  const board = (!type || type === "general purpose") && model && boards.test(model.value) && "board";
  const shape = board || (isMachine(type, virtual) && "virtual") || (system && !system.probably && bySystem[system.key]) || (type && (byType[type] ?? "other"));
  if (!shape) return null;
  const words = visible(label);
  return (
    <span className={here ? "symbol" : "symbol symbol--was"} role="img" aria-label={words} title={words}>
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d={shapes[shape]} fillRule="evenodd" />
      </svg>
    </span>
  );
}
