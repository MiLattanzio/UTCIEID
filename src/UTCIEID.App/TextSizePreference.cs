using System.Globalization;

namespace UTCIEID.App;

// Kept separate from the card vault so the unlock screen is readable too.
internal sealed class TextSizePreference
{
    internal const int Minimum = 90, Default = 100, Maximum = 150, Step = 10;
    private readonly string? _file;
    public int Percent { get; private set; } = Default;

    public static TextSizePreference Load()
    {
        string? config = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        if (config is null || !Path.IsPathFullyQualified(config))
            config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
        return new TextSizePreference(Path.Combine(config, "utcieid.milattanzio", "text-size"));
    }

    public TextSizePreference(string? file = null)
    {
        _file = file;
        if (file is null) return;
        try
        {
            if (new FileInfo(file) is { Exists: true, Length: <= 3 }
                && int.TryParse(File.ReadAllText(file), NumberStyles.None, CultureInfo.InvariantCulture, out int value)
                && value is >= Minimum and <= Maximum && value % Step == 0)
                Percent = value;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    public void Increase() => Set(Percent + Step);
    public void Decrease() => Set(Percent - Step);
    public void Reset() => Set(Default);

    private void Set(int value)
    {
        Percent = Math.Clamp(value, Minimum, Maximum);
        if (_file is null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
            File.WriteAllText(_file + ".tmp", Percent.ToString(CultureInfo.InvariantCulture));
            File.Move(_file + ".tmp", _file, overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Keep the new size for this session even if storage is unavailable.
            Console.Error.WriteLine("UTCIEID: impossibile salvare la dimensione del testo.");
        }
    }
}
