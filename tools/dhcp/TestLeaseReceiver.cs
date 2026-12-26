// Takes reports of made-up leases on loopback, for Test-ScheduledDhcpLeases.ps1. Windows PowerShell 5.1 has to compile it.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace Panoptes {
    public sealed class TestLeaseReceiver : IDisposable {
        readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
        readonly Thread thread;
        readonly string key;
        readonly List<string> posts = new List<string>();
        public readonly int Port;
        // As if somebody had revoked the key.
        public volatile bool Refuse;
        public volatile int Refused;
        volatile bool stopped;

        public TestLeaseReceiver(X509Certificate2 certificate, string key) {
            this.key = key;
            listener.Start();
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            thread = new Thread(() => {
                while (!stopped) {
                    try {
                        using (var client = listener.AcceptTcpClient())
                        using (var tls = new SslStream(client.GetStream())) {
                            tls.ReadTimeout = tls.WriteTimeout = 5000;
                            tls.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
                            Receive(tls);
                        }
                    } catch (Exception e) {
                        if (!stopped) Console.Error.WriteLine("Loopback request failed: " + e.GetType().Name);
                    }
                }
            });
            thread.IsBackground = true;
            thread.Start();
        }

        // What was accepted so far, as JSON.
        public string[] Posts() { lock (posts) return posts.ToArray(); }

        void Receive(Stream tls) {
            if (Line(tls) != "POST /api/v1/dhcp-leases HTTP/1.1") return;
            int length = 0;
            string sent = null;
            for (string line; (line = Line(tls)) != ""; ) {
                if (line == null) return;
                if (line.StartsWith("Content-Length: ")) length = int.Parse(line.Substring(16));
                if (line.StartsWith("Authorization: Bearer ")) sent = line.Substring(22);
                if (line.Equals("Expect: 100-continue", StringComparison.OrdinalIgnoreCase)) Send(tls, "HTTP/1.1 100 Continue\r\n\r\n");
            }
            if (length < 1 || length > 65536) return;
            var body = new byte[length];
            for (int have = 0, more; have < length; have += more)
                if ((more = tls.Read(body, have, length - have)) == 0) return;
            string text;
            using (var plain = new StreamReader(new GZipStream(new MemoryStream(body), CompressionMode.Decompress), Encoding.UTF8)) text = plain.ReadToEnd();
            bool good = sent == key && !Refuse;
            if (good) lock (posts) posts.Add(text);
            else Refused++;
            string answer = good ? "{\"accepted\":true}" : "{\"accepted\":false}";
            Send(tls, "HTTP/1.1 " + (good ? "200 OK" : "401 Unauthorized") + "\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: " + answer.Length + "\r\n\r\n" + answer);
        }

        // The body is packed, so nothing may read ahead.
        static string Line(Stream stream) {
            var line = new StringBuilder();
            for (int b; (b = stream.ReadByte()) != '\n'; ) {
                if (b < 0 || line.Length > 8192) return null;
                if (b != '\r') line.Append((char)b);
            }
            return line.ToString();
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
