using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using FolderLock.Core;

namespace FolderLock.Tests;

public class ThumbsTests
{
    private static bool IsJpeg(byte[] data) =>
        data.Length > 2 && data[0] == 0xFF && data[1] == 0xD8;

    private static string MakePng(string dir, string name, int width = 640, int height = 480)
    {
        string path = Path.Combine(dir, name);
        using var bmp = new Bitmap(width, height);
        using (var g = Graphics.FromImage(bmp))
            g.Clear(Color.SteelBlue);
        bmp.Save(path, ImageFormat.Png);
        return path;
    }

    [Fact]
    public void TryGetThumbnail_Image_ProducesJpeg_AndIsCached()
    {
        using var ws = new TempWorkspace();
        string png = MakePng(ws.Root, "pic.png");

        byte[]? first = Thumbs.TryGetThumbnail(png);
        Assert.NotNull(first);
        Assert.True(IsJpeg(first!));
        // A 640x480 source must be scaled into the 320px box.
        using (var img = Image.FromStream(new MemoryStream(first!)))
            Assert.Equal(320, img.Width);

        // Second call: same bytes, now served from the disk cache.
        byte[]? second = Thumbs.TryGetThumbnail(png);
        Assert.NotNull(second);
        Assert.Equal(first, second);
    }

    [Fact]
    public void TryGetThumbnail_NonMedia_ReturnsNull()
    {
        using var ws = new TempWorkspace();
        string txt = Path.Combine(ws.Root, "notes.txt");
        File.WriteAllText(txt, "plain text");
        Assert.Null(Thumbs.TryGetThumbnail(txt));
        Assert.Null(Thumbs.TryGetThumbnail(Path.Combine(ws.Root, "missing.png")));
    }

    [Fact]
    public void TryGetThumbnail_Video_ExtractsFirstFrame_WhenFfmpegAvailable()
    {
        if (!Thumbs.VideoAvailable)
            return; // no ffmpeg on this machine; the UI falls back to <video> posters

        using var ws = new TempWorkspace();
        string mp4 = Path.Combine(ws.Root, "clip.mp4");
        using (var p = Process.Start(new ProcessStartInfo("ffmpeg",
                   $"-nostdin -hide_banner -loglevel error -f lavfi -i testsrc=duration=1:size=320x240:rate=10 -y \"{mp4}\"")
               { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true })!)
        {
            Assert.True(p.WaitForExit(30_000));
            Assert.Equal(0, p.ExitCode);
        }
        Assert.True(File.Exists(mp4));

        byte[]? thumb = Thumbs.TryGetThumbnail(mp4);
        Assert.NotNull(thumb);
        Assert.True(IsJpeg(thumb!));
        using (var img = Image.FromStream(new MemoryStream(thumb!)))
            Assert.Equal(320, img.Width); // scaled into the box, aspect preserved
    }
}
