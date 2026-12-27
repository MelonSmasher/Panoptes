/** What the search for an address leaves behind when it leads straight to the device that has it. */
export interface SearchedFor {
  searched?: string;
  /** Nobody has it, and the switch that it leads to has it on an interface. */
  named?: boolean;
}
