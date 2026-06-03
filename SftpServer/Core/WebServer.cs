using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace SftpServer.Core
{
    public class WebServer
    {
        private readonly HttpListener _listener;
        private readonly SshServerManager _sshServerManager;
        private readonly SftpClientManager _clientManager = new SftpClientManager();
        private readonly List<string> _logs = new List<string>();
        private readonly object _lock = new object();

        // Server Configuration State
        public int Port { get; private set; } = 2222;
        public string SharedFolder { get; private set; } = string.Empty;
        public Dictionary<string, string> Users { get; private set; } = new Dictionary<string, string>();

        // LocalSend-style concepts
        public string ServerName { get; private set; }
        public List<string> LocalIPs { get; private set; }
        public string GeneratedUser { get; private set; } = "sftp";
        public string GeneratedPassword { get; private set; }

        // Master Security State
        public string MasterPassword { get; set; } = "admin";
        private readonly string _sessionToken = Guid.NewGuid().ToString();

        // Local Browser Path
        private string _currentLocalPath;

        // Progress Tracking
        private double _transferProgress = 0;
        private string _transferStatus = "Ready.";

        // Client presence & LAN discovery state
        private DateTime _lastClientPing = DateTime.MinValue;
        private readonly Dictionary<string, (string Name, string IP, int Port, string User, string Pass, DateTime LastSeen)> _discoveredClients = 
            new Dictionary<string, (string Name, string IP, int Port, string User, string Pass, DateTime LastSeen)>();
        private UdpClient? _udpListener;
        private UdpClient? _udpSender;

        public WebServer(SshServerManager sshServerManager)
        {
            _sshServerManager = sshServerManager;
            _listener = new HttpListener();
            _listener.Prefixes.Add("http://localhost:5050/");

            // Hook up SshServerManager logs to our shared web log list
            _sshServerManager.LogMessage += (sender, msg) => AddLog(msg);

            // Default shared folder to User home folder
            SharedFolder = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            _currentLocalPath = SharedFolder;

            // Generate LocalSend identity and credentials
            ServerName = FriendlyNameGenerator.Generate();
            GeneratedPassword = new Random().Next(1000, 9999).ToString();
            Users[GeneratedUser] = GeneratedPassword;

            // Detect network addresses
            LocalIPs = DetectLocalIPs();
        }

        public void Start()
        {
            _listener.Start();
            AddLog("Web Control Panel server started at http://localhost:5050/");
            
            Task.Run(async () =>
            {
                while (_listener.IsListening)
                {
                    try
                    {
                        var context = await _listener.GetContextAsync();
                        _ = Task.Run(() => HandleRequestAsync(context));
                    }
                    catch (HttpListenerException) { break; }
                    catch (Exception ex)
                    {
                        AddLog($"Web server error: {ex.Message}");
                    }
                }
            });

            // Start LAN Discovery listeners & broadcasters
            StartUdpListener();
            StartUdpBroadcaster();
        }

        public void Stop()
        {
            try
            {
                _listener.Stop();
                _listener.Close();
                _clientManager.Disconnect();
                _udpListener?.Close();
                _udpSender?.Close();
            }
            catch { }
        }

        private void StartUdpListener()
        {
            Task.Run(async () =>
            {
                try
                {
                    _udpListener = new UdpClient();
                    _udpListener.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    _udpListener.Client.Bind(new IPEndPoint(IPAddress.Any, 5052));

                    while (_listener.IsListening)
                    {
                        var result = await _udpListener.ReceiveAsync();
                        string payload = Encoding.UTF8.GetString(result.Buffer);
                        try
                        {
                            using var doc = JsonDocument.Parse(payload);
                            var root = doc.RootElement;
                            string name = root.GetProperty("name").GetString() ?? "";
                            string ip = root.GetProperty("ip").GetString() ?? "";
                            int port = root.GetProperty("port").GetInt32();
                            string user = root.GetProperty("user").GetString() ?? "";
                            string pass = root.GetProperty("pass").GetString() ?? "";

                            string senderIp = result.RemoteEndPoint.Address.ToString();
                            if (ip == "127.0.0.1" || string.IsNullOrEmpty(ip))
                            {
                                ip = senderIp;
                            }

                            string key = $"{ip}:{port}";
                            lock (_lock)
                            {
                                _discoveredClients[key] = (name, ip, port, user, pass, DateTime.UtcNow);
                            }
                        }
                        catch { }
                    }
                }
                catch (Exception ex)
                {
                    // Ignore socket close exceptions during shutdown
                    if (_listener.IsListening)
                    {
                        AddLog($"UDP Listener Error: {ex.Message}");
                    }
                }
            });
        }

        private void StartUdpBroadcaster()
        {
            Task.Run(async () =>
            {
                try
                {
                    _udpSender = new UdpClient();
                    _udpSender.EnableBroadcast = true;
                    var broadcastEP = new IPEndPoint(IPAddress.Broadcast, 5052);

                    while (_listener.IsListening)
                    {
                        // Check if `/client` page is active (last ping within 15 seconds)
                        bool isClientPageActive = (DateTime.UtcNow - _lastClientPing).TotalSeconds < 15;
                        if (isClientPageActive)
                        {
                            string primaryIp = LocalIPs.Count > 0 ? LocalIPs[0] : "127.0.0.1";
                            var info = new
                            {
                                name = ServerName,
                                ip = primaryIp,
                                port = Port,
                                user = GeneratedUser,
                                pass = GeneratedPassword
                            };

                            string payload = JsonSerializer.Serialize(info);
                            byte[] buffer = Encoding.UTF8.GetBytes(payload);
                            await _udpSender.SendAsync(buffer, buffer.Length, broadcastEP);
                        }

                        // Clean up stale clients (no announcement in 10 seconds)
                        lock (_lock)
                        {
                            var staleKeys = new List<string>();
                            foreach (var pair in _discoveredClients)
                            {
                                if ((DateTime.UtcNow - pair.Value.LastSeen).TotalSeconds > 10)
                                {
                                    staleKeys.Add(pair.Key);
                                }
                            }
                            foreach (var key in staleKeys)
                            {
                                _discoveredClients.Remove(key);
                            }
                        }

                        await Task.Delay(3000); // Broadcast every 3 seconds
                    }
                }
                catch (Exception ex)
                {
                    if (_listener.IsListening)
                    {
                        AddLog($"UDP Broadcaster Error: {ex.Message}");
                    }
                }
            });
        }

        private bool IsAuthenticated(HttpListenerRequest req)
        {
            // Simple Cookie check
            var cookie = req.Cookies["sftp_session"];
            return cookie != null && cookie.Value == _sessionToken;
        }

        private async Task HandleRequestAsync(HttpListenerContext context)
        {
            var req = context.Request;
            var resp = context.Response;

            // CORS Policy support
            resp.Headers.Add("Access-Control-Allow-Origin", "*");
            resp.Headers.Add("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
            resp.Headers.Add("Access-Control-Allow-Headers", "Content-Type");

            if (req.HttpMethod == "OPTIONS")
            {
                resp.StatusCode = (int)HttpStatusCode.OK;
                resp.Close();
                return;
            }

            try
            {
                string path = req.Url?.AbsolutePath ?? "/";

                // Public login route and authentication gate
                if (path == "/api/login" && req.HttpMethod == "POST")
                {
                    resp.ContentType = "application/json";
                    using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                    string body = await reader.ReadToEndAsync();
                    using var doc = JsonDocument.Parse(body);
                    string pass = doc.RootElement.GetProperty("password").GetString() ?? "";

                    bool success = (pass == MasterPassword);
                    if (success)
                    {
                        // Set Session Cookie
                        var cookie = new Cookie("sftp_session", _sessionToken)
                        {
                            Path = "/",
                            HttpOnly = true
                        };
                        resp.AppendCookie(cookie);
                        AddLog("Administrator successfully authenticated from web panel.");
                    }
                    else
                    {
                        AddLog("Warning: Failed authentication attempt to web control panel.");
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { success }));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    return;
                }

                if (path == "/api/public/info" && req.HttpMethod == "GET")
                {
                    resp.ContentType = "application/json";
                    string json;
                    lock (_lock)
                    {
                        var info = new
                        {
                            serverName = ServerName,
                            localIPs = LocalIPs,
                            port = Port,
                            generatedUser = GeneratedUser,
                            generatedPassword = GeneratedPassword
                        };
                        json = JsonSerializer.Serialize(info);
                    }
                    byte[] buffer = Encoding.UTF8.GetBytes(json);
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    return;
                }

                if (path == "/api/client/ping" && req.HttpMethod == "POST")
                {
                    lock (_lock)
                    {
                        _lastClientPing = DateTime.UtcNow;
                    }
                    resp.StatusCode = (int)HttpStatusCode.OK;
                    return;
                }

                // Serve Master HTML
                if (path == "/" || path == "/index.html" || path == "/master")
                {
                    resp.ContentType = "text/html; charset=utf-8";
                    string htmlPath = Path.Combine(AppContext.BaseDirectory, "Core", "Master.html");
                    if (!File.Exists(htmlPath))
                    {
                        htmlPath = Path.Combine(Directory.GetCurrentDirectory(), "Core", "Master.html");
                    }

                    if (File.Exists(htmlPath))
                    {
                        byte[] buffer = await File.ReadAllBytesAsync(htmlPath);
                        resp.ContentLength64 = buffer.Length;
                        await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    }
                    else
                    {
                        byte[] buffer = Encoding.UTF8.GetBytes("<h1>Error: Master.html not found!</h1>");
                        resp.StatusCode = (int)HttpStatusCode.NotFound;
                        await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    }
                    return;
                }

                // Serve Client HTML
                if (path == "/client")
                {
                    resp.ContentType = "text/html; charset=utf-8";
                    string htmlPath = Path.Combine(AppContext.BaseDirectory, "Core", "Client.html");
                    if (!File.Exists(htmlPath))
                    {
                        htmlPath = Path.Combine(Directory.GetCurrentDirectory(), "Core", "Client.html");
                    }

                    if (File.Exists(htmlPath))
                    {
                        byte[] buffer = await File.ReadAllBytesAsync(htmlPath);
                        resp.ContentLength64 = buffer.Length;
                        await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    }
                    else
                    {
                        byte[] buffer = Encoding.UTF8.GetBytes("<h1>Error: Client.html not found!</h1>");
                        resp.StatusCode = (int)HttpStatusCode.NotFound;
                        await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    }
                    return;
                }

                // Secure API endpoints
                if (!IsAuthenticated(req))
                {
                    resp.StatusCode = (int)HttpStatusCode.Unauthorized;
                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { error = "Unauthorized" }));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                    return;
                }

                if (path == "/api/status" && req.HttpMethod == "GET")
                {
                    resp.ContentType = "application/json";
                    string json;
                    lock (_lock)
                    {
                        var state = new
                        {
                            isRunning = _sshServerManager.IsRunning,
                            port = Port,
                            sharedFolder = SharedFolder,
                            users = Users,
                            logs = _logs.ToArray(),
                            serverName = ServerName,
                            localIPs = LocalIPs,
                            generatedUser = GeneratedUser,
                            generatedPassword = GeneratedPassword,
                            clientConnected = _clientManager.IsConnected,
                            localPath = _currentLocalPath,
                            remotePath = _clientManager.CurrentRemotePath,
                            transferProgress = _transferProgress,
                            transferStatus = _transferStatus
                        };
                        json = JsonSerializer.Serialize(state);
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes(json);
                    resp.ContentLength64 = buffer.Length;
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else if (path == "/api/master/discovered" && req.HttpMethod == "GET")
                {
                    resp.ContentType = "application/json";
                    string json;
                    lock (_lock)
                    {
                        var list = new List<object>();
                        foreach (var pair in _discoveredClients)
                        {
                            list.Add(new
                            {
                                name = pair.Value.Name,
                                ip = pair.Value.IP,
                                port = pair.Value.Port,
                                user = pair.Value.User,
                                pass = pair.Value.Pass
                            });
                        }
                        json = JsonSerializer.Serialize(list);
                    }
                    byte[] buffer = Encoding.UTF8.GetBytes(json);
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else if (path == "/api/configure" && req.HttpMethod == "POST")
                {
                    using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                    string body = await reader.ReadToEndAsync();
                    using var doc = JsonDocument.Parse(body);
                    var root = doc.RootElement;

                    lock (_lock)
                    {
                        if (root.TryGetProperty("port", out var pProp))
                            Port = pProp.GetInt32();

                        if (root.TryGetProperty("sharedFolder", out var sfProp))
                            SharedFolder = sfProp.GetString() ?? string.Empty;
                    }

                    AddLog("Local server settings updated.");
                    resp.StatusCode = (int)HttpStatusCode.OK;
                }
                else if (path == "/api/start" && req.HttpMethod == "POST")
                {
                    resp.ContentType = "application/json";
                    bool success = false;
                    string message = string.Empty;

                    try
                    {
                        if (!_sshServerManager.IsRunning)
                        {
                            if (string.IsNullOrEmpty(SharedFolder) || !Directory.Exists(SharedFolder))
                            {
                                message = "Shared Folder directory does not exist or is invalid.";
                            }
                            else
                            {
                                _sshServerManager.Start(Port, SharedFolder, Users);
                                success = true;
                            }
                        }
                        else
                        {
                            message = "Server is already running.";
                        }
                    }
                    catch (Exception ex) { message = ex.Message; }

                    string json = JsonSerializer.Serialize(new { success, message });
                    byte[] buffer = Encoding.UTF8.GetBytes(json);
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else if (path == "/api/stop" && req.HttpMethod == "POST")
                {
                    if (_sshServerManager.IsRunning)
                    {
                        _sshServerManager.Stop();
                    }
                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { success = true }));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                
                // --- Consolidated Built-in Client APIs ---
                else if (path == "/api/client/connect" && req.HttpMethod == "POST")
                {
                    resp.ContentType = "application/json";
                    using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                    string body = await reader.ReadToEndAsync();
                    using var doc = JsonDocument.Parse(body);
                    var root = doc.RootElement;

                    string host = root.GetProperty("host").GetString() ?? "127.0.0.1";
                    int port = root.GetProperty("port").GetInt32();
                    string username = root.GetProperty("username").GetString() ?? "sftp";
                    string pass = root.GetProperty("password").GetString() ?? "";

                    bool success = false;
                    string message = string.Empty;

                    try
                    {
                        await _clientManager.ConnectAsync(host, port, username, pass);
                        success = true;
                        AddLog($"Connected to client SFTP server at {host}:{port}");
                    }
                    catch (Exception ex)
                    {
                        message = ex.Message;
                        AddLog($"Failed to connect to client SFTP server: {ex.Message}");
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { success, message }));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else if (path == "/api/client/disconnect" && req.HttpMethod == "POST")
                {
                    _clientManager.Disconnect();
                    AddLog("Client SFTP connection closed.");
                    resp.StatusCode = (int)HttpStatusCode.OK;
                }
                else if (path == "/api/local/list" && req.HttpMethod == "GET")
                {
                    resp.ContentType = "application/json";
                    var items = new List<object>();

                    var parent = Directory.GetParent(_currentLocalPath);
                    if (parent != null)
                    {
                        items.Add(new { name = "..", fullPath = parent.FullName, isDirectory = true, sizeDisplay = "<Folder>", type = "Folder" });
                    }

                    foreach (var dir in Directory.GetDirectories(_currentLocalPath))
                    {
                        var info = new DirectoryInfo(dir);
                        items.Add(new { name = info.Name, fullPath = info.FullName, isDirectory = true, sizeDisplay = "<Folder>", type = "Folder" });
                    }

                    foreach (var file in Directory.GetFiles(_currentLocalPath))
                    {
                        var info = new FileInfo(file);
                        items.Add(new { name = info.Name, fullPath = info.FullName, isDirectory = false, sizeDisplay = FormatSize(info.Length), type = "File" });
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(items));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else if (path == "/api/local/navigate" && req.HttpMethod == "POST")
                {
                    using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                    string body = await reader.ReadToEndAsync();
                    using var doc = JsonDocument.Parse(body);
                    string newPath = doc.RootElement.GetProperty("path").GetString() ?? string.Empty;

                    if (Directory.Exists(newPath))
                    {
                        _currentLocalPath = newPath;
                        resp.StatusCode = (int)HttpStatusCode.OK;
                    }
                    else
                    {
                        resp.StatusCode = (int)HttpStatusCode.BadRequest;
                    }
                }
                else if (path == "/api/client/list" && req.HttpMethod == "GET")
                {
                    resp.ContentType = "application/json";
                    var items = new List<object>();

                    if (_clientManager.IsConnected)
                    {
                        if (_clientManager.CurrentRemotePath != "/" && !string.IsNullOrEmpty(_clientManager.CurrentRemotePath))
                        {
                            items.Add(new { name = "..", fullPath = GetRemoteParentPath(_clientManager.CurrentRemotePath), isDirectory = true, sizeDisplay = "<Folder>", attributes = "d" });
                        }

                        var files = await _clientManager.ListFilesAsync(_clientManager.CurrentRemotePath);
                        foreach (var file in files)
                        {
                            if (file.Name == "." || file.Name == "..") continue;
                            items.Add(new
                            {
                                name = file.Name,
                                fullPath = file.FullName,
                                isDirectory = file.IsDirectory,
                                sizeDisplay = file.IsDirectory ? "<Folder>" : FormatSize(file.Length),
                                attributes = file.Attributes?.ToString() ?? ""
                            });
                        }
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(items));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else if (path == "/api/client/navigate" && req.HttpMethod == "POST")
                {
                    using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                    string body = await reader.ReadToEndAsync();
                    using var doc = JsonDocument.Parse(body);
                    string newPath = doc.RootElement.GetProperty("path").GetString() ?? "/";

                    _clientManager.CurrentRemotePath = newPath;
                    resp.StatusCode = (int)HttpStatusCode.OK;
                }
                else if (path == "/api/client/newfolder" && req.HttpMethod == "POST")
                {
                    resp.ContentType = "application/json";
                    using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                    string body = await reader.ReadToEndAsync();
                    using var doc = JsonDocument.Parse(body);
                    string folderName = doc.RootElement.GetProperty("name").GetString() ?? "NewFolder";

                    bool success = false;
                    string message = string.Empty;

                    if (_clientManager.IsConnected)
                    {
                        string newPath = _clientManager.CurrentRemotePath.EndsWith('/') 
                            ? $"{_clientManager.CurrentRemotePath}{folderName}" 
                            : $"{_clientManager.CurrentRemotePath}/{folderName}";
                        try
                        {
                            await _clientManager.CreateDirectoryAsync(newPath);
                            success = true;
                            AddLog($"Created directory on remote client: {folderName}");
                        }
                        catch (Exception ex) { message = ex.Message; }
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { success, message }));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else if (path == "/api/client/delete" && req.HttpMethod == "POST")
                {
                    resp.ContentType = "application/json";
                    using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                    string body = await reader.ReadToEndAsync();
                    using var doc = JsonDocument.Parse(body);
                    var root = doc.RootElement;
                    string remotePath = root.GetProperty("remotePath").GetString() ?? string.Empty;
                    bool isDir = root.GetProperty("isDirectory").GetBoolean();

                    bool success = false;
                    string message = string.Empty;

                    if (_clientManager.IsConnected && !string.IsNullOrEmpty(remotePath))
                    {
                        try
                        {
                            if (isDir)
                                await _clientManager.DeleteDirectoryAsync(remotePath);
                            else
                                await _clientManager.DeleteFileAsync(remotePath);

                            success = true;
                            AddLog($"Deleted remote item on client: {remotePath}");
                        }
                        catch (Exception ex) { message = ex.Message; }
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { success, message }));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else if (path == "/api/client/transfer" && req.HttpMethod == "POST")
                {
                    resp.ContentType = "application/json";
                    using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                    string body = await reader.ReadToEndAsync();
                    using var doc = JsonDocument.Parse(body);
                    var root = doc.RootElement;
                    
                    string direction = root.GetProperty("direction").GetString() ?? "upload"; // upload OR download
                    string localPath = root.GetProperty("localPath").GetString() ?? string.Empty;
                    string remotePath = root.GetProperty("remotePath").GetString() ?? string.Empty;
                    string fileName = root.GetProperty("name").GetString() ?? string.Empty;

                    bool success = false;
                    string message = string.Empty;

                    try
                    {
                        if (direction == "upload")
                        {
                            if (File.Exists(localPath) && _clientManager.IsConnected)
                            {
                                string targetRemoteFile = _clientManager.CurrentRemotePath.EndsWith('/') 
                                    ? $"{_clientManager.CurrentRemotePath}{fileName}" 
                                    : $"{_clientManager.CurrentRemotePath}/{fileName}";

                                long totalBytes = new FileInfo(localPath).Length;
                                _transferProgress = 0;
                                _transferStatus = $"Uploading {fileName}...";

                                await _clientManager.UploadFileAsync(localPath, targetRemoteFile, (uploaded) =>
                                {
                                    lock (_lock)
                                    {
                                        _transferProgress = totalBytes > 0 ? ((double)uploaded / totalBytes) * 100 : 100;
                                    }
                                });
                                success = true;
                                _transferStatus = "Upload finished.";
                                AddLog($"Uploaded file {fileName} to client.");
                            }
                            else
                            {
                                message = "Local file not found or client not connected.";
                            }
                        }
                        else if (direction == "download")
                        {
                            if (_clientManager.IsConnected && !string.IsNullOrEmpty(remotePath))
                            {
                                string targetLocalFile = Path.Combine(_currentLocalPath, fileName);
                                long totalBytes = await _clientManager.GetFileSizeAsync(remotePath);
                                _transferProgress = 0;
                                _transferStatus = $"Downloading {fileName}...";

                                await _clientManager.DownloadFileAsync(remotePath, targetLocalFile, (downloaded) =>
                                {
                                    lock (_lock)
                                    {
                                        _transferProgress = totalBytes > 0 ? ((double)downloaded / totalBytes) * 100 : 100;
                                    }
                                });
                                success = true;
                                _transferStatus = "Download finished.";
                                AddLog($"Downloaded file {fileName} from client.");
                            }
                            else
                            {
                                message = "Client not connected or remote file invalid.";
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        message = ex.Message;
                        _transferStatus = "Transfer failed: " + ex.Message;
                        AddLog($"File transfer error: {ex.Message}");
                    }
                    finally
                    {
                        _transferProgress = 0;
                    }

                    byte[] buffer = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { success, message }));
                    await resp.OutputStream.WriteAsync(buffer, 0, buffer.Length);
                }
                else
                {
                    resp.StatusCode = (int)HttpStatusCode.NotFound;
                }
            }
            catch (Exception ex)
            {
                resp.StatusCode = (int)HttpStatusCode.InternalServerError;
                AddLog($"Handler exception: {ex.Message}");
            }
            finally
            {
                try { resp.Close(); } catch { }
            }
        }

        private void AddLog(string msg)
        {
            lock (_lock)
            {
                _logs.Add(msg);
                if (_logs.Count > 100)
                {
                    _logs.RemoveAt(0);
                }
            }
        }

        private List<string> DetectLocalIPs()
        {
            var ips = new List<string>();
            try
            {
                foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up &&
                        ni.NetworkInterfaceType != System.Net.NetworkInformation.NetworkInterfaceType.Loopback)
                    {
                        foreach (var ip in ni.GetIPProperties().UnicastAddresses)
                        {
                            if (ip.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                            {
                                ips.Add(ip.Address.ToString());
                            }
                        }
                    }
                }
            }
            catch { }
            if (ips.Count == 0) ips.Add("127.0.0.1");
            return ips;
        }

        private static string FormatSize(long bytes)
        {
            string[] suffixes = { "B", "KB", "MB", "GB", "TB" };
            double val = bytes;
            int i = 0;
            while (val >= 1024 && i < suffixes.Length - 1)
            {
                val /= 1024;
                i++;
            }
            return $"{val:0.##} {suffixes[i]}";
        }

        private static string GetRemoteParentPath(string path)
        {
            if (path == "/" || string.IsNullOrEmpty(path)) return "/";
            int idx = path.LastIndexOf('/');
            if (idx <= 0) return "/";
            return path.Substring(0, idx);
        }
    }
}
