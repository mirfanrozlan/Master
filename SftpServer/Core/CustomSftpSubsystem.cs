using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using FxSsh.Services;

namespace SftpServer.Core
{
    public class CustomSftpSubsystem
    {
        private readonly Channel _channel;
        private readonly string _rootFolder;
        private readonly Dictionary<string, string> _openHandles = new Dictionary<string, string>(); // handle -> path
        private readonly Dictionary<string, List<string>> _dirEnumerators = new Dictionary<string, List<string>>(); // handle -> files list
        private readonly Dictionary<string, int> _dirIndex = new Dictionary<string, int>(); // handle -> current index
        private readonly Dictionary<string, FileStream> _fileStreams = new Dictionary<string, FileStream>(); // handle -> Stream

        private readonly MemoryStream _incomingBuffer = new MemoryStream();

        private const byte SSH_FXP_INIT = 1;
        private const byte SSH_FXP_VERSION = 2;
        private const byte SSH_FXP_OPEN = 3;
        private const byte SSH_FXP_CLOSE = 4;
        private const byte SSH_FXP_READ = 5;
        private const byte SSH_FXP_WRITE = 6;
        private const byte SSH_FXP_LSTAT = 7;
        private const byte SSH_FXP_OPENDIR = 11;
        private const byte SSH_FXP_READDIR = 12;
        private const byte SSH_FXP_REMOVE = 13;
        private const byte SSH_FXP_MKDIR = 14;
        private const byte SSH_FXP_RMDIR = 15;
        private const byte SSH_FXP_REALPATH = 16;
        private const byte SSH_FXP_STAT = 17;

        private const byte SSH_FXP_STATUS = 101;
        private const byte SSH_FXP_HANDLE = 102;
        private const byte SSH_FXP_DATA = 103;
        private const byte SSH_FXP_NAME = 104;
        private const byte SSH_FXP_ATTRS = 105;

        private const uint SSH_FX_OK = 0;
        private const uint SSH_FX_EOF = 1;
        private const uint SSH_FX_NO_SUCH_FILE = 2;
        private const uint SSH_FX_PERMISSION_DENIED = 3;
        private const uint SSH_FX_FAILURE = 4;

        // Attribute flags
        private const uint SSH_FILEXFER_ATTR_SIZE = 0x00000001;
        private const uint SSH_FILEXFER_ATTR_UIDGID = 0x00000002;
        private const uint SSH_FILEXFER_ATTR_PERMISSIONS = 0x00000004;
        private const uint SSH_FILEXFER_ATTR_ACMODTIME = 0x00000008;

        public CustomSftpSubsystem(Channel channel, string rootFolder)
        {
            _channel = channel;
            _rootFolder = Path.GetFullPath(rootFolder);
        }

        public void Start()
        {
            _channel.DataReceived += OnDataReceived;
        }

        private void OnDataReceived(object? sender, byte[] data)
        {
            lock (_incomingBuffer)
            {
                long pos = _incomingBuffer.Position;
                _incomingBuffer.Seek(0, SeekOrigin.End);
                _incomingBuffer.Write(data, 0, data.Length);
                _incomingBuffer.Position = pos;

                while (true)
                {
                    if (_incomingBuffer.Length - _incomingBuffer.Position < 4)
                        break;

                    byte[] lenBytes = new byte[4];
                    _incomingBuffer.ReadExactly(lenBytes, 0, 4);
                    uint packetLength = ReadUInt32BE(lenBytes, 0);

                    if (_incomingBuffer.Length - _incomingBuffer.Position < packetLength)
                    {
                        // Rewind back before the 4 length bytes
                        _incomingBuffer.Position -= 4;
                        break;
                    }

                    byte[] packetBytes = new byte[packetLength];
                    _incomingBuffer.ReadExactly(packetBytes, 0, (int)packetLength);

                    ProcessPacket(packetBytes);
                }

                // If buffer is empty or we processed everything, clean it up
                if (_incomingBuffer.Position == _incomingBuffer.Length)
                {
                    _incomingBuffer.SetLength(0);
                    _incomingBuffer.Position = 0;
                }
            }
        }

        private void ProcessPacket(byte[] packet)
        {
            if (packet.Length == 0) return;

            byte type = packet[0];
            int offset = 1;

            switch (type)
            {
                case SSH_FXP_INIT:
                    {
                        uint version = ReadUInt32BE(packet, offset);
                        SendVersionResponse();
                        break;
                    }
                case SSH_FXP_REALPATH:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string path = ReadString(packet, ref offset);
                        SendRealPathResponse(id, path);
                        break;
                    }
                case SSH_FXP_OPENDIR:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string path = ReadString(packet, ref offset);
                        SendOpenDirResponse(id, path);
                        break;
                    }
                case SSH_FXP_READDIR:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string handle = ReadString(packet, ref offset);
                        SendReadDirResponse(id, handle);
                        break;
                    }
                case SSH_FXP_CLOSE:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string handle = ReadString(packet, ref offset);
                        SendCloseResponse(id, handle);
                        break;
                    }
                case SSH_FXP_STAT:
                case SSH_FXP_LSTAT:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string path = ReadString(packet, ref offset);
                        SendStatResponse(id, path);
                        break;
                    }
                case SSH_FXP_OPEN:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string path = ReadString(packet, ref offset);
                        uint pflags = ReadUInt32BE(packet, offset); offset += 4;
                        // Ignore attributes for now
                        SendOpenResponse(id, path, pflags);
                        break;
                    }
                case SSH_FXP_READ:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string handle = ReadString(packet, ref offset);
                        ulong fileOffset = ReadUInt64BE(packet, offset); offset += 8;
                        uint length = ReadUInt32BE(packet, offset);
                        SendReadResponse(id, handle, fileOffset, length);
                        break;
                    }
                case SSH_FXP_WRITE:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string handle = ReadString(packet, ref offset);
                        ulong fileOffset = ReadUInt64BE(packet, offset); offset += 8;
                        uint dataLength = ReadUInt32BE(packet, offset); offset += 4;
                        byte[] data = new byte[dataLength];
                        Buffer.BlockCopy(packet, offset, data, 0, (int)dataLength);
                        SendWriteResponse(id, handle, fileOffset, data);
                        break;
                    }
                case SSH_FXP_REMOVE:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string path = ReadString(packet, ref offset);
                        SendRemoveResponse(id, path);
                        break;
                    }
                case SSH_FXP_RMDIR:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string path = ReadString(packet, ref offset);
                        SendRmDirResponse(id, path);
                        break;
                    }
                case SSH_FXP_MKDIR:
                    {
                        uint id = ReadUInt32BE(packet, offset); offset += 4;
                        string path = ReadString(packet, ref offset);
                        SendMkDirResponse(id, path);
                        break;
                    }
                default:
                    {
                        if (packet.Length >= 5)
                        {
                            uint id = ReadUInt32BE(packet, 1);
                            SendStatusResponse(id, SSH_FX_FAILURE, "Unsupported request type");
                        }
                        break;
                    }
            }
        }

        private void SendVersionResponse()
        {
            var ms = new MemoryStream();
            WriteByte(ms, SSH_FXP_VERSION);
            WriteUInt32BE(ms, 3); // SFTP version 3
            SendPacket(ms.ToArray());
        }

        private void SendRealPathResponse(uint id, string path)
        {
            string resolvedPath = ResolvePath(path);
            
            // Convert to relative path matching our virtual SFTP filesystem
            string virtualPath = GetVirtualPath(resolvedPath);

            var ms = new MemoryStream();
            WriteByte(ms, SSH_FXP_NAME);
            WriteUInt32BE(ms, id);
            WriteUInt32BE(ms, 1); // Count
            
            WriteString(ms, virtualPath); // File Name
            WriteString(ms, virtualPath); // Long Name (dummy)
            WriteUInt32BE(ms, 0); // No attributes

            SendPacket(ms.ToArray());
        }

        private void SendOpenDirResponse(uint id, string path)
        {
            string resolvedPath = ResolvePath(path);
            if (!Directory.Exists(resolvedPath))
            {
                SendStatusResponse(id, SSH_FX_NO_SUCH_FILE, "Directory not found");
                return;
            }

            string handle = Guid.NewGuid().ToString("N");
            _openHandles[handle] = resolvedPath;

            var files = new List<string> { ".", ".." };
            try
            {
                foreach (var entry in Directory.GetFileSystemEntries(resolvedPath))
                {
                    files.Add(Path.GetFileName(entry));
                }
            }
            catch { }

            _dirEnumerators[handle] = files;
            _dirIndex[handle] = 0;

            var ms = new MemoryStream();
            WriteByte(ms, SSH_FXP_HANDLE);
            WriteUInt32BE(ms, id);
            WriteString(ms, handle);

            SendPacket(ms.ToArray());
        }

        private void SendReadDirResponse(uint id, string handle)
        {
            if (!_openHandles.TryGetValue(handle, out string? resolvedPath) ||
                !_dirEnumerators.TryGetValue(handle, out var files) ||
                !_dirIndex.TryGetValue(handle, out int currentIndex))
            {
                SendStatusResponse(id, SSH_FX_FAILURE, "Invalid handle");
                return;
            }

            if (currentIndex >= files.Count)
            {
                SendStatusResponse(id, SSH_FX_EOF, "End of directory");
                return;
            }

            // We can return a batch of files. Let's return up to 20 files at once.
            int batchSize = Math.Min(20, files.Count - currentIndex);

            var ms = new MemoryStream();
            WriteByte(ms, SSH_FXP_NAME);
            WriteUInt32BE(ms, id);
            WriteUInt32BE(ms, (uint)batchSize);

            for (int i = 0; i < batchSize; i++)
            {
                string filename = files[currentIndex + i];
                string fullPath = Path.Combine(resolvedPath, filename);

                WriteString(ms, filename);
                
                // Construct a Unix-like longname for listing
                string longName = ConstructLongName(fullPath, filename);
                WriteString(ms, longName);

                WriteFileAttributes(ms, fullPath);
            }

            _dirIndex[handle] = currentIndex + batchSize;
            SendPacket(ms.ToArray());
        }

        private void SendCloseResponse(uint id, string handle)
        {
            if (_openHandles.ContainsKey(handle))
            {
                _openHandles.Remove(handle);
                _dirEnumerators.Remove(handle);
                _dirIndex.Remove(handle);
            }

            if (_fileStreams.TryGetValue(handle, out var stream))
            {
                stream.Dispose();
                _fileStreams.Remove(handle);
            }

            SendStatusResponse(id, SSH_FX_OK, "Closed");
        }

        private void SendStatResponse(uint id, string path)
        {
            string resolvedPath = ResolvePath(path);
            if (!File.Exists(resolvedPath) && !Directory.Exists(resolvedPath))
            {
                SendStatusResponse(id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                return;
            }

            var ms = new MemoryStream();
            WriteByte(ms, SSH_FXP_ATTRS);
            WriteUInt32BE(ms, id);
            WriteFileAttributes(ms, resolvedPath);

            SendPacket(ms.ToArray());
        }

        private void SendOpenResponse(uint id, string path, uint pflags)
        {
            string resolvedPath = ResolvePath(path);
            
            // Flags
            // SSH_FXF_READ = 0x00000001
            // SSH_FXF_WRITE = 0x00000002
            // SSH_FXF_APPEND = 0x00000004
            // SSH_FXF_CREAT = 0x00000008
            // SSH_FXF_TRUNC = 0x00000010
            // SSH_FXF_EXCL = 0x00000020
            
            FileMode mode = FileMode.Open;
            FileAccess access = FileAccess.Read;

            bool isWrite = (pflags & 0x00000002) != 0;
            bool isAppend = (pflags & 0x00000004) != 0;
            bool isCreate = (pflags & 0x00000008) != 0;
            bool isTrunc = (pflags & 0x00000010) != 0;

            if (isWrite)
            {
                access = FileAccess.ReadWrite;
                if (isCreate)
                {
                    mode = isTrunc ? FileMode.Create : FileMode.OpenOrCreate;
                }
                else
                {
                    mode = isTrunc ? FileMode.Truncate : FileMode.Open;
                }
            }

            try
            {
                // Ensure directory path exists if we are creating a file
                if (isCreate && !File.Exists(resolvedPath))
                {
                    var parentDir = Path.GetDirectoryName(resolvedPath);
                    if (!string.IsNullOrEmpty(parentDir) && !Directory.Exists(parentDir))
                    {
                        Directory.CreateDirectory(parentDir);
                    }
                }

                var fs = new FileStream(resolvedPath, mode, access, FileShare.ReadWrite);
                string handle = Guid.NewGuid().ToString("N");
                
                _openHandles[handle] = resolvedPath;
                _fileStreams[handle] = fs;

                var ms = new MemoryStream();
                WriteByte(ms, SSH_FXP_HANDLE);
                WriteUInt32BE(ms, id);
                WriteString(ms, handle);

                SendPacket(ms.ToArray());
            }
            catch (Exception ex)
            {
                SendStatusResponse(id, SSH_FX_PERMISSION_DENIED, ex.Message);
            }
        }

        private void SendReadResponse(uint id, string handle, ulong fileOffset, uint length)
        {
            if (!_fileStreams.TryGetValue(handle, out var fs))
            {
                SendStatusResponse(id, SSH_FX_FAILURE, "Invalid file handle");
                return;
            }

            try
            {
                if ((long)fileOffset >= fs.Length)
                {
                    SendStatusResponse(id, SSH_FX_EOF, "EOF reached");
                    return;
                }

                fs.Position = (long)fileOffset;
                byte[] buffer = new byte[length];
                int read = fs.Read(buffer, 0, (int)length);

                if (read <= 0)
                {
                    SendStatusResponse(id, SSH_FX_EOF, "EOF reached");
                    return;
                }

                var ms = new MemoryStream();
                WriteByte(ms, SSH_FXP_DATA);
                WriteUInt32BE(ms, id);
                WriteUInt32BE(ms, (uint)read);
                ms.Write(buffer, 0, read);

                SendPacket(ms.ToArray());
            }
            catch (Exception ex)
            {
                SendStatusResponse(id, SSH_FX_FAILURE, ex.Message);
            }
        }

        private void SendWriteResponse(uint id, string handle, ulong fileOffset, byte[] data)
        {
            if (!_fileStreams.TryGetValue(handle, out var fs))
            {
                SendStatusResponse(id, SSH_FX_FAILURE, "Invalid file handle");
                return;
            }

            try
            {
                fs.Position = (long)fileOffset;
                fs.Write(data, 0, data.Length);
                fs.Flush();

                SendStatusResponse(id, SSH_FX_OK, "Written successfully");
            }
            catch (Exception ex)
            {
                SendStatusResponse(id, SSH_FX_FAILURE, ex.Message);
            }
        }

        private void SendRemoveResponse(uint id, string path)
        {
            string resolvedPath = ResolvePath(path);
            try
            {
                if (File.Exists(resolvedPath))
                {
                    File.Delete(resolvedPath);
                    SendStatusResponse(id, SSH_FX_OK, "File removed");
                }
                else
                {
                    SendStatusResponse(id, SSH_FX_NO_SUCH_FILE, "No such file");
                }
            }
            catch (Exception ex)
            {
                SendStatusResponse(id, SSH_FX_PERMISSION_DENIED, ex.Message);
            }
        }

        private void SendRmDirResponse(uint id, string path)
        {
            string resolvedPath = ResolvePath(path);
            try
            {
                if (Directory.Exists(resolvedPath))
                {
                    Directory.Delete(resolvedPath, true);
                    SendStatusResponse(id, SSH_FX_OK, "Directory removed");
                }
                else
                {
                    SendStatusResponse(id, SSH_FX_NO_SUCH_FILE, "No such directory");
                }
            }
            catch (Exception ex)
            {
                SendStatusResponse(id, SSH_FX_PERMISSION_DENIED, ex.Message);
            }
        }

        private void SendMkDirResponse(uint id, string path)
        {
            string resolvedPath = ResolvePath(path);
            try
            {
                if (!Directory.Exists(resolvedPath))
                {
                    Directory.CreateDirectory(resolvedPath);
                    SendStatusResponse(id, SSH_FX_OK, "Directory created");
                }
                else
                {
                    SendStatusResponse(id, SSH_FX_FAILURE, "Directory already exists");
                }
            }
            catch (Exception ex)
            {
                SendStatusResponse(id, SSH_FX_PERMISSION_DENIED, ex.Message);
            }
        }

        private void SendStatusResponse(uint id, uint statusCode, string message)
        {
            var ms = new MemoryStream();
            WriteByte(ms, SSH_FXP_STATUS);
            WriteUInt32BE(ms, id);
            WriteUInt32BE(ms, statusCode);
            WriteString(ms, message);
            WriteString(ms, "en"); // Language

            SendPacket(ms.ToArray());
        }

        private string ResolvePath(string path)
        {
            if (string.IsNullOrEmpty(path) || path == "/")
            {
                return _rootFolder;
            }

            // Clean path separators
            string relative = path.Replace('\\', '/');
            if (relative.StartsWith("/"))
            {
                relative = relative.Substring(1);
            }

            // Path Traversal Security Protection
            string combined = Path.Combine(_rootFolder, relative);
            string fullPath = Path.GetFullPath(combined);

            if (!fullPath.StartsWith(_rootFolder, StringComparison.OrdinalIgnoreCase))
            {
                // Prevent path traversal escape
                return _rootFolder;
            }

            return fullPath;
        }

        private string GetVirtualPath(string resolvedPath)
        {
            if (resolvedPath.Equals(_rootFolder, StringComparison.OrdinalIgnoreCase))
            {
                return "/";
            }

            string relative = resolvedPath.Substring(_rootFolder.Length);
            relative = relative.Replace('\\', '/');
            if (!relative.StartsWith("/"))
            {
                relative = "/" + relative;
            }
            return relative;
        }

        private void WriteFileAttributes(MemoryStream ms, string fullPath)
        {
            uint flags = 0;
            long size = 0;
            uint permissions = 0;

            bool isDirectory = Directory.Exists(fullPath);
            bool isFile = File.Exists(fullPath);

            if (isFile)
            {
                try
                {
                    var fi = new FileInfo(fullPath);
                    size = fi.Length;
                    flags |= SSH_FILEXFER_ATTR_SIZE;
                }
                catch { }
            }

            flags |= SSH_FILEXFER_ATTR_PERMISSIONS;
            // Standard directory/file permissions octal maps (040777 / 0100777)
            permissions = isDirectory ? (uint)0x41FF : (uint)0x81FF; // drwxrwxrwx or -rwxrwxrwx

            WriteUInt32BE(ms, flags);
            if ((flags & SSH_FILEXFER_ATTR_SIZE) != 0)
            {
                WriteUInt64BE(ms, (ulong)size);
            }
            if ((flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0)
            {
                WriteUInt32BE(ms, permissions);
            }
        }

        private string ConstructLongName(string fullPath, string name)
        {
            bool isDirectory = Directory.Exists(fullPath);
            string typeChar = isDirectory ? "d" : "-";
            string sizeStr = "0";

            if (!isDirectory && File.Exists(fullPath))
            {
                try
                {
                    sizeStr = new FileInfo(fullPath).Length.ToString();
                }
                catch { }
            }

            // standard ls -l format output mockup:
            // drwxr-xr-x    1 owner    group           0 May 26 12:00 name
            return $"{typeChar}rwxr-xr-x    1 sftp     sftp     {sizeStr.PadLeft(8)} May 26 12:00 {name}";
        }

        private void SendPacket(byte[] payload)
        {
            byte[] sizeHeader = new byte[4];
            WriteUInt32BE(sizeHeader, 0, (uint)payload.Length);
            _channel.SendData(sizeHeader);
            _channel.SendData(payload);
        }

        // --- Stream Helper Writers ---
        private void WriteByte(Stream s, byte b)
        {
            s.WriteByte(b);
        }

        private void WriteUInt32BE(Stream s, uint val)
        {
            s.WriteByte((byte)(val >> 24));
            s.WriteByte((byte)(val >> 16));
            s.WriteByte((byte)(val >> 8));
            s.WriteByte((byte)val);
        }

        private void WriteUInt32BE(byte[] buffer, int offset, uint val)
        {
            buffer[offset] = (byte)(val >> 24);
            buffer[offset + 1] = (byte)(val >> 16);
            buffer[offset + 2] = (byte)(val >> 8);
            buffer[offset + 3] = (byte)val;
        }

        private void WriteUInt64BE(Stream s, ulong val)
        {
            s.WriteByte((byte)(val >> 56));
            s.WriteByte((byte)(val >> 48));
            s.WriteByte((byte)(val >> 40));
            s.WriteByte((byte)(val >> 32));
            s.WriteByte((byte)(val >> 24));
            s.WriteByte((byte)(val >> 16));
            s.WriteByte((byte)(val >> 8));
            s.WriteByte((byte)val);
        }

        private void WriteString(Stream s, string str)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(str);
            WriteUInt32BE(s, (uint)bytes.Length);
            s.Write(bytes, 0, bytes.Length);
        }

        // --- Bytes Readers ---
        private uint ReadUInt32BE(byte[] data, int offset)
        {
            return ((uint)data[offset] << 24) |
                   ((uint)data[offset + 1] << 16) |
                   ((uint)data[offset + 2] << 8) |
                   (uint)data[offset + 3];
        }

        private ulong ReadUInt64BE(byte[] data, int offset)
        {
            return ((ulong)data[offset] << 56) |
                   ((ulong)data[offset + 1] << 48) |
                   ((ulong)data[offset + 2] << 40) |
                   ((ulong)data[offset + 3] << 32) |
                   ((ulong)data[offset + 4] << 24) |
                   ((ulong)data[offset + 5] << 16) |
                   ((ulong)data[offset + 6] << 8) |
                   (ulong)data[offset + 7];
        }

        private string ReadString(byte[] data, ref int offset)
        {
            uint len = ReadUInt32BE(data, offset);
            offset += 4;
            string val = Encoding.UTF8.GetString(data, offset, (int)len);
            offset += (int)len;
            return val;
        }
    }
}
