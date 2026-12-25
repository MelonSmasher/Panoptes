import type { HitFacts } from "../data/types";

/** What virtual machines run on, by the server's key for it. The server has them in internal/classify/virtual.go. */
export const hypervisors: Record<string, string> = {
  bhyve: "bhyve", "hyper-v": "Hyper-V", kvm: "KVM", nutanix: "Nutanix", parallels: "Parallels", proxmox: "Proxmox", virtualbox: "VirtualBox", vmware: "VMware", xen: "Xen",
};

type Virtual = HitFacts["virtual"];

/** Whether it's one, as far as anybody knows. Somebody can also have said that it's none. */
export const isVirtual = (virtual: Virtual): virtual is NonNullable<Virtual> => virtual !== undefined && virtual.key !== "no";

/** Only a computer is called a virtual machine in place of what it is. A virtual firewall is a firewall first. */
export const isMachine = (type: string | undefined, virtual: Virtual): boolean => isVirtual(virtual) && (!type || type === "general purpose");

/**
 * In words. Mostly only its address says so, and some hosts have such addresses too. So "probably" is about whether it's one:
 * "probably a virtual machine, on VMware". Only if that's certain can it be about what it runs on.
 */
export function virtualWords({ value, probably, onProbably }: NonNullable<Virtual>): string {
  if (probably) return `probably a virtual machine${value && `, on ${value}`}`;
  return value ? `virtual machine${onProbably ? ", probably" : ""} on ${value}` : "virtual machine";
}
