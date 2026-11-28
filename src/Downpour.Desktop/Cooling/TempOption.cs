namespace Downpour_Desktop.Cooling;

public sealed class TempOption
{
    public TempOption(string key, string label)
    {
        Key = key;
        Label = label;
    }

    public string Key { get; }

    public string Label { get; }

    public override string ToString() => Label;
}
