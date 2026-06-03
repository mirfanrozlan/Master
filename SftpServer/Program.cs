using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using SftpServer.Core;

namespace SftpServer
{
    class Program
    {
        static void Main(string[] args)
        {
            Console.WriteLine("==================================================================");
            Console.WriteLine("                  MASTER SFTP CONSOLE CONTROL PANEL");
            Console.WriteLine("==================================================================\n");

            var serverManager = new SshServerManager();
            var webServer = new WebServer(serverManager);

            // Set master login PIN to 1234
            string masterPassword = "1234";
            webServer.MasterPassword = masterPassword;

            // Log server events to console as well
            serverManager.LogMessage += (sender, message) => 
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] [SFTP] {message}");
            };

            Console.WriteLine("Starting Master Web Control Panel on http://localhost:5050/...");
            try
            {
                webServer.Start();
                
                // Auto-start the background SFTP server on launch so the client doesn't need to do anything
                serverManager.Start(webServer.Port, webServer.SharedFolder, webServer.Users);
                
                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine("\nWeb GUI started successfully! Launching in browser...");
                Console.ResetColor();

                Console.WriteLine("\n================= LOCALSEND AUTO-CONNECTION DETAILS =================");
                Console.WriteLine($"  Device Name           :  {webServer.ServerName}");
                Console.WriteLine($"  Local LAN Address     :  {string.Join(", ", webServer.LocalIPs.ConvertAll(ip => $"{ip}:{webServer.Port}"))}");
                Console.WriteLine($"  Listener Credentials  :  {webServer.GeneratedUser} / {webServer.GeneratedPassword}");
                Console.WriteLine("=====================================================================");

                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("\n=================== SECURITY AUTHORIZATION KEY =====================");
                Console.WriteLine($"  Master Password PIN   :  {masterPassword}");
                Console.WriteLine("  (Enter this PIN in the browser login popup to unlock console)");
                Console.WriteLine("=====================================================================");
                Console.ResetColor();

                OpenBrowser("http://localhost:5050/");

                Console.WriteLine("\n--------------------------------------------------");
                Console.WriteLine("Keep this terminal window open to keep server alive.");
                Console.WriteLine("Press Ctrl+C inside this window to stop.");
                Console.WriteLine("--------------------------------------------------\n");

                // Keep app alive
                var keepAliveEvent = new System.Threading.ManualResetEvent(false);
                Console.CancelKeyPress += (sender, e) =>
                {
                    e.Cancel = true;
                    Console.WriteLine("\nShutting down master console...");
                    webServer.Stop();
                    serverManager.Stop();
                    keepAliveEvent.Set();
                };

                keepAliveEvent.WaitOne();
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"\nFailed to start dashboard: {ex.Message}");
                Console.ResetColor();
            }
        }

        private static void OpenBrowser(string url)
        {
            try
            {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                }
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    Process.Start("open", url);
                }
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                {
                    Process.Start("xdg-open", url);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Could not automatically open browser: {ex.Message}");
                Console.WriteLine($"Please manually open: {url}");
            }
        }
    }
}
