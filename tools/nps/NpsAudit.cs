using System;
using System.Runtime.InteropServices;
namespace Panoptes {
    public static class NpsAudit {
        [DllImport("advapi32.dll")]
        [return: MarshalAs(UnmanagedType.U1)]
        static extern bool AuditQuerySystemPolicy(ref Guid id, uint count, out IntPtr policy);
        [DllImport("advapi32.dll")]
        static extern void AuditFree(IntPtr policy);
        public static int? Read() {
            Guid id = new Guid("0cce9243-69ae-11d9-bed3-505054503030");
            IntPtr policy;
            if (!AuditQuerySystemPolicy(ref id, 1, out policy)) return null;
            // AUDIT_POLICY_INFORMATION starts with the subcategory GUID, then AuditingInformation.
            try { return Marshal.ReadInt32(policy, 16); } finally { AuditFree(policy); }
        }
    }
}
