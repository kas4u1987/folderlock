using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Security.Cryptography;
using System.Text;

namespace FolderLock.Core;

/// <summary>
/// On-demand thumbnails for the serve UI, cached on disk under
/// %LOCALAPPDATA%\FolderLock\thumbs.
///
///   images (jpg/png/bmp/gif/tif): GDI+ via System.Drawing.Common, scaled into
///   a 320px box, saved as JPEG.
///   videos (mp4/mkv/mov/webm/avi/m4v): first frame via ffmpeg when one is
///   found (PATH first, then a couple of well-known locations). Without ffmpeg
///   the UI falls back to a browser-rendered &lt;video preload="metadata"&gt; poster.
///
/// The cache key is path + length + last-write time, so edits invalidate
/// automatically. Anything that fails to generate simply returns null and the
/// caller serves the original file (or no thumbnail).
/// </summary>
public static class Thumbs
{
    public const int MaxEdge = 320;

    private static readonly HashSet<string> ImageExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tif", ".tiff" };

    private static readonly HashSet<string> VideoExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".mp4", ".m4v", ".mkv", ".mov", ".webm", ".avi" };

    public static bool IsImage(string fileName) => ImageExtensions.Contains(Path.GetExtension(fileName));

    public static bool IsVideo(string fileName) => VideoExtensions.Contains(Path.GetExtension(fileName));

    private static readonly Lazy<string?> Ffmpeg = new(ProbeFfmpeg);

    /// <summary>True when an ffmpeg binary was found (video thumbnails possible).</summary>
    public static bool VideoAvailable => Ffmpeg.Value is not null;

    private static string? ProbeFfmpeg()
    {
        // 1. PATH.
        try
        {
            var psi = new ProcessStartInfo("ffmpeg", "-version")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p is not null && p.WaitForExit(5000) && p.ExitCode == 0)
                return "ffmpeg";
        }
        catch
        {
            // Not on PATH — try known locations.
        }

        // 2. ComfyUI's imageio-ffmpeg bundle, if present.
        try
        {
            string bin = @"C:\Users\con_k\ComfyUI\venv\Lib\site-packages\imageio_ffmpeg\binaries";
            if (Directory.Exists(bin))
            {
                string? found = Directory.EnumerateFiles(bin, "ffmpeg-*.exe").FirstOrDefault();
                if (found is not null)
                    return found;
            }
        }
        catch
        {
            // Best effort.
        }

        return null;
    }

    private static string CacheDir
    {
        get
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "FolderLock", "thumbs");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    private static string CacheKey(string path, long length, DateTime modifiedUtc)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{path}|{length}|{modifiedUtc:O}"));
        return Convert.ToHexString(hash, 0, 12).ToLowerInvariant() + ".jpg";
    }

    /// <summary>
    /// Get a JPEG thumbnail for <paramref name="path"/> (cached on disk).
    /// Returns null when the file is not an image/video, generation fails, or
    /// the source is unreadable — callers then serve the original.
    /// </summary>
    public static byte[]? TryGetThumbnail(string path)
    {
        try
        {
            if (!File.Exists(path))
                return null;

            var info = new FileInfo(path);
            string cached = Path.Combine(CacheDir, CacheKey(path, info.Length, info.LastWriteTimeUtc));
            if (File.Exists(cached))
                return File.ReadAllBytes(cached);

            byte[]? jpeg = IsImage(path) ? TryImage(path) : IsVideo(path) ? TryVideo(path) : null;
            if (jpeg is null)
                return null;

            string tmp = cached + ".tmp";
            File.WriteAllBytes(tmp, jpeg);
            File.Move(tmp, cached, overwrite: true);
            return jpeg;
        }
        catch
        {
            return null; // thumbnails are best effort
        }
    }

    private static byte[]? TryImage(string path)
    {
        using var source = Image.FromFile(path);
        if (source.Width == 0 || source.Height == 0)
            return null;

        float scale = Math.Min((float)MaxEdge / source.Width, (float)MaxEdge / source.Height);
        if (scale > 1f)
            scale = 1f; // never upscale
        int width = Math.Max(1, (int)Math.Round(source.Width * scale));
        int height = Math.Max(1, (int)Math.Round(source.Height * scale));

        using var bitmap = new Bitmap(width, height);
        using (var g = Graphics.FromImage(bitmap))
        {
            g.Clear(Color.White); // transparency would turn black in JPEG
            g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.HighQuality;
            g.DrawImage(source, 0, 0, width, height);
        }

        using var stream = new MemoryStream();
        bitmap.Save(stream, ImageFormat.Jpeg);
        return stream.ToArray();
    }

    private static byte[]? TryVideo(string path)
    {
        string? ffmpeg = Ffmpeg.Value;
        if (ffmpeg is null)
            return null;

        // Fast-seek 1.5s in; retry at 0 for clips shorter than that.
        foreach (string seek in new[] { "00:00:01.5", "00:00:00" })
        {
            byte[]? frame = RunFfmpeg(ffmpeg, path, seek);
            if (frame is not null)
                return frame;
        }
        return null;
    }

    private static byte[]? RunFfmpeg(string ffmpeg, string path, string seek)
    {
        string tmp = Path.Combine(CacheDir, "frame-" + Guid.NewGuid().ToString("N") + ".jpg");
        try
        {
            var psi = new ProcessStartInfo(ffmpeg,
                $"-nostdin -hide_banner -loglevel error -ss {seek} -i \"{path}\" " +
                $"-frames:v 1 -vf \"scale={MaxEdge}:-2\" -q:v 5 \"{tmp}\"")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            using var p = Process.Start(psi);
            if (p is null)
                return null;
            if (!p.WaitForExit(20_000))
            {
                try { p.Kill(entireProcessTree: true); } catch { /* best effort */ }
                return null;
            }
            if (p.ExitCode != 0 || !File.Exists(tmp))
                return null;

            return File.ReadAllBytes(tmp);
        }
        catch
        {
            return null;
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* best effort */ }
        }
    }
}
