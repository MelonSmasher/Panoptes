// Answer only empty sign-in reports on loopback. Do not retain or log request data.
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace Panoptes {
    public sealed class TestReceiver : IDisposable {
        readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
        readonly Thread thread;
        public readonly int Port;
        public volatile int FirstCount, SecondCount;
        volatile bool stopped;

        public TestReceiver(X509Certificate2 certificate, string first, string second) {
            listener.Start();
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            thread = new Thread(() => {
                while (!stopped) {
                    try {
                        using (var client = listener.AcceptTcpClient())
                        using (var tls = new SslStream(client.GetStream())) {
                            tls.ReadTimeout = tls.WriteTimeout = 5000;
                            tls.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
                            Receive(tls, first, second);
                        }
                    } catch (Exception e) {
                        if (!stopped) Console.Error.WriteLine("Loopback request failed: " + e.GetType().Name);
                    }
                }
            });
            thread.IsBackground = true;
            thread.Start();
        }

        void Receive(Stream tls, string first, string second) {
            var reader = new StreamReader(tls, Encoding.ASCII);
            if (reader.ReadLine() != "POST /api/v1/network-signins HTTP/1.1") return;
            int length = 0;
            string key = null;
            for (string line; (line = reader.ReadLine()) != ""; ) {
                if (line == null) return;
                if (line.StartsWith("Content-Length: ")) length = int.Parse(line.Substring(16));
                if (line.StartsWith("Authorization: Bearer ")) key = line.Substring(22);
                if (line.Equals("Expect: 100-continue", StringComparison.OrdinalIgnoreCase))
                    Send(tls, "HTTP/1.1 100 Continue\r\n\r\n");
            }
            if (length < 1 || length > 65536) return;
            var body = new char[length];
            if (reader.ReadBlock(body, 0, length) != length) return;
            // A gap here means that the sender could not read its own bookmark back.
            var text = new string(body);
            if (!text.Contains("\"Records\":[]") || !text.Contains("\"Gap\":null")) {
                Console.Error.WriteLine("Loopback report refused: records or a gap");
                return;
            }
            if (key == first) FirstCount++;
            else if (key == second) SecondCount++;
            else return;
            const string answer = "{\"accepted\":0,\"refused\":0}";
            Send(tls, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: " +
                answer.Length + "\r\n\r\n" + answer);
        }

        // Asks Windows to sign in somebody who does not exist, over the network type. Gives the error.
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool LogonUserW(string user, string domain, string password, int type, int provider, out IntPtr token);
        public static int RefusedSignIn(string user) {
            IntPtr token;
            return LogonUserW(user, ".", Guid.NewGuid().ToString(), 3, 0, out token) ? 0 : Marshal.GetLastWin32Error();
        }

        static void Send(Stream stream, string text) {
            byte[] bytes = Encoding.ASCII.GetBytes(text);
            stream.Write(bytes, 0, bytes.Length);
        }

        public void Dispose() {
            stopped = true;
            listener.Stop();
            thread.Join(6000);
        }
    }
}
