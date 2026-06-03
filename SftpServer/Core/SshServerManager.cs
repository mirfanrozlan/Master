using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using FxSsh;
using FxSsh.Messages.Userauth;

namespace SftpServer.Core
{
    public class SshServerManager
    {
        private SshServer? _server;
        private string _sharedFolder = string.Empty;
        private Dictionary<string, string> _users = new Dictionary<string, string>();

        public bool IsRunning { get; private set; }
        public event EventHandler<string>? LogMessage;

        public void Start(int port, string sharedFolder, Dictionary<string, string> users)
        {
            if (IsRunning) return;

            _sharedFolder = sharedFolder;
            _users = new Dictionary<string, string>(users); // Thread-safe copy

            // Generate an RSA key pair for the host key
            string rsaKey = GenerateHostKey();

            // Set up the StartingInfo with the selected port
            var startingInfo = new StartingInfo(System.Net.IPAddress.Any, port, "SSH-2.0-MasterSftpServer");
            
            _server = new SshServer(startingInfo);
            _server.AddHostKey("ssh-rsa", rsaKey);
            _server.AddHostKey("rsa-sha2-256", rsaKey);
            _server.AddHostKey("rsa-sha2-512", rsaKey);
            
            _server.ConnectionAccepted += OnConnectionAccepted;

            // Start the server in the background to avoid blocking the UI thread
            Task.Run(() =>
            {
                try
                {
                    _server.Start();
                }
                catch (Exception ex)
                {
                    Log($"Server fault: {ex.Message}");
                }
            });

            IsRunning = true;
            Log($"Server started on port {port}. Virtual root mapped to {_sharedFolder}");
        }

        public void Stop()
        {
            if (!IsRunning || _server == null) return;

            _server.Stop();
            _server = null;
            IsRunning = false;

            Log("Server stopped.");
        }

        private void OnConnectionAccepted(object? sender, FxSsh.Session e)
        {
            Log($"Client connected: {e.ClientVersion}");

            e.ServiceRegistered += (ss, args) =>
            {
                // Handle authentication
                if (args is FxSsh.Services.UserauthService userauth)
                {
                    userauth.Userauth += (sss, eee) =>
                    {
                        if (eee.AuthMethod == "password")
                        {
                            // Validate incoming SSH connections against the username/password list
                            if (_users.TryGetValue(eee.Username, out string? expectedPwd) && expectedPwd == eee.Password)
                            {
                                Log($"User '{eee.Username}' authenticated successfully.");
                                eee.Result = true;
                            }
                            else
                            {
                                Log($"Authentication failed for user '{eee.Username}'.");
                                eee.Result = false;
                            }
                        }
                    };
                }
                // Handle connection/session features (e.g. SFTP subsystem)
                else if (args is FxSsh.Services.ConnectionService connection)
                {
                    connection.CommandOpened += (sss, eee) =>
                    {
                        if (eee.ShellType == "subsystem" && eee.CommandText == "sftp")
                        {
                            Log($"SFTP Subsystem session requested by {e.ClientVersion}");

                            var sftpSubsystem = new CustomSftpSubsystem(eee.Channel, _sharedFolder);
                            sftpSubsystem.Start();

                            Log($"Channel mapped for SFTP root: {_sharedFolder}. custom subsystem started.");
                        }
                        else
                        {
                            Log($"Denied command: {eee.ShellType} - {eee.CommandText}");
                            if (eee.Channel != null)
                            {
                                // Reject non-SFTP commands if we only want an SFTP server
                                eee.Channel.SendClose();
                            }
                        }
                    };
                }
            };

            e.Disconnected += (ss, args) =>
            {
                Log($"Client disconnected: {e.ClientVersion}");
            };
        }

        private string GenerateHostKey()
        {
            // Generate a random 2048-bit RSA host key
            using var rsa = RSA.Create(2048);
            var privateKey = rsa.ExportRSAPrivateKey();
            // Wrap in PEM format which FxSsh expects
            var pem = new string(PemEncoding.Write("RSA PRIVATE KEY", privateKey));
            return pem;
        }

        private void Log(string message)
        {
            LogMessage?.Invoke(this, message);
        }
    }
}
