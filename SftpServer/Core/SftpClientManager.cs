using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Renci.SshNet;
using Renci.SshNet.Sftp;

namespace SftpServer.Core
{
    public class SftpClientManager
    {
        private Renci.SshNet.SftpClient? _client;
        public bool IsConnected => _client != null && _client.IsConnected;
        public string CurrentRemotePath { get; set; } = "/";

        public async Task ConnectAsync(string host, int port, string username, string password)
        {
            Disconnect();
            _client = new Renci.SshNet.SftpClient(host, port, username, password);
            await Task.Run(() => _client.Connect());
            CurrentRemotePath = _client.WorkingDirectory ?? "/";
        }

        public void Disconnect()
        {
            if (_client != null)
            {
                try
                {
                    if (_client.IsConnected) _client.Disconnect();
                    _client.Dispose();
                }
                catch { }
                _client = null;
            }
        }

        public async Task<IEnumerable<ISftpFile>> ListFilesAsync(string path)
        {
            if (_client == null || !_client.IsConnected)
                throw new InvalidOperationException("Client is not connected.");

            return await Task.Run(() => _client.ListDirectory(path));
        }

        public async Task UploadFileAsync(string localPath, string remotePath, Action<ulong> progressCallback)
        {
            if (_client == null || !_client.IsConnected)
                throw new InvalidOperationException("Client is not connected.");

            using var fs = new FileStream(localPath, FileMode.Open, FileAccess.Read);
            await Task.Run(() => _client.UploadFile(fs, remotePath, progressCallback));
        }

        public async Task DownloadFileAsync(string remotePath, string localPath, Action<ulong> progressCallback)
        {
            if (_client == null || !_client.IsConnected)
                throw new InvalidOperationException("Client is not connected.");

            using var fs = new FileStream(localPath, FileMode.Create, FileAccess.Write);
            await Task.Run(() => _client.DownloadFile(remotePath, fs, progressCallback));
        }

        public async Task DeleteFileAsync(string path)
        {
            if (_client == null || !_client.IsConnected)
                throw new InvalidOperationException("Client is not connected.");

            await Task.Run(() => _client.DeleteFile(path));
        }

        public async Task DeleteDirectoryAsync(string path)
        {
            if (_client == null || !_client.IsConnected)
                throw new InvalidOperationException("Client is not connected.");

            await Task.Run(() => _client.DeleteDirectory(path));
        }

        public async Task CreateDirectoryAsync(string path)
        {
            if (_client == null || !_client.IsConnected)
                throw new InvalidOperationException("Client is not connected.");

            await Task.Run(() => _client.CreateDirectory(path));
        }

        public async Task<long> GetFileSizeAsync(string path)
        {
            if (_client == null || !_client.IsConnected)
                throw new InvalidOperationException("Client is not connected.");

            var file = await Task.Run(() => _client.Get(path));
            return file.Attributes.Size;
        }
    }
}
