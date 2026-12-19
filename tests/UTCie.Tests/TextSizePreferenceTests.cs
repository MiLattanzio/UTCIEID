using NUnit.Framework;
using UTCIEID.App;

namespace UTCie.Tests;

public class TextSizePreferenceTests
{
    private string _directory = null!;
    private string Setting => Path.Combine(_directory, "text-size");

    [SetUp] public void Setup() => _directory = Directory.CreateTempSubdirectory("utcieid-text-").FullName;
    [TearDown] public void Cleanup() => Directory.Delete(_directory, true);

    [Test]
    public void ChangesAndResetSurviveRestart()
    {
        var size = new TextSizePreference(Setting);
        Assert.That(size.Percent, Is.EqualTo(100));
        Assert.That(File.Exists(Setting), Is.False);
        size.Increase();
        size.Increase();
        size.Decrease();
        Assert.That(File.ReadAllText(Setting), Is.EqualTo("110"));
        var reopened = new TextSizePreference(Setting);
        Assert.That(reopened.Percent, Is.EqualTo(110));
        reopened.Reset();
        Assert.That(new TextSizePreference(Setting).Percent, Is.EqualTo(100));
    }

    [Test]
    public void RepeatedTapsStayInRange()
    {
        var size = new TextSizePreference();
        for (int i = 0; i < 10; i++) size.Increase();
        Assert.That(size.Percent, Is.EqualTo(150));
        for (int i = 0; i < 10; i++) size.Decrease();
        Assert.That(size.Percent, Is.EqualTo(90));
    }

    [TestCase("")]
    [TestCase("abc")]
    [TestCase("80")]
    [TestCase("115")]
    [TestCase("160")]
    [TestCase("1100")]
    public void InvalidSettingRestoresReadableDefault(string invalid)
    {
        File.WriteAllText(Setting, invalid);
        Assert.That(new TextSizePreference(Setting).Percent, Is.EqualTo(100));
    }

    [Test]
    public void UnavailableDirectoryStillAllowsResizing()
    {
        File.WriteAllText(Setting, "existing file");
        var size = new TextSizePreference(Path.Combine(Setting, "text-size"));
        size.Increase();
        Assert.That(size.Percent, Is.EqualTo(110));
        Assert.That(File.ReadAllText(Setting), Is.EqualTo("existing file"));
    }
}
