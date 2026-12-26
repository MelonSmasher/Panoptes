# Four questions for a version

Some devices only say on request which version they run. Workers ask four of them, each with one request, once a day, on a port that a scan
has found open:

| Question | Where | What it reads |
|---|---|---|
| `esxi` | 443, `RetrieveServiceContent` | version and build |
| `winrm` | 5985 and 5986, the challenge before a login | the build of Windows |
| `airplay` | 7000, `GET /info` | model and version of Apple's own devices |
| `chromecast` | 8008, `/setup/eureka_info` | firmware of Google's own devices |

- **Nobody signs in.** The challenge of WinRM comes before a name is given. Names in an answer aren't kept.
- **What's known isn't asked.** If mDNS, SMB, RDP or SNMP has given the version already, there's no question (`tells` in `rules.yaml`). An
  answer alone doesn't count for that, or nobody would hear of the next version.
- **Never** to machines, medical devices, printers, visitors and excluded addresses.
- **Windows is only good for support dates.** The build doesn't say which updates are installed, and nearly every CVE ends within a build.
  Comparing it would make thousands of possible matches for each computer.
- **Not asked:** QNAP's `authLogin.cgi` is where people sign in, and Synology's API doesn't say the version. Both say it over mDNS.
