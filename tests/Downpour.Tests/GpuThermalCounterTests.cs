using Downpour.Service;

namespace Downpour.Tests;

public sealed class GpuThermalCounterTests
{
    [Fact]
    public void BusiestEngineSumsProcessesPerEngineAndKeepsGpusSeparate()
    {
        var items = new List<(string, double)>
        {
            // GPU A, 3D engine 0: two processes share it -> 30 + 25 = 55
            ("pid_10_luid_0x00000000_0x0000f50d_phys_0_eng_0_engtype_3D", 30),
            ("pid_11_luid_0x00000000_0x0000f50d_phys_0_eng_0_engtype_3D", 25),
            // GPU B, 3D engine 0: 40. Grouping by engine type alone would wrongly report 95.
            ("pid_12_luid_0x00000000_0x0001072a_phys_0_eng_0_engtype_3D", 40),
            // GPU A, video decode engine: 10
            ("pid_10_luid_0x00000000_0x0000f50d_phys_0_eng_5_engtype_VideoDecode", 10),
        };
        Assert.Equal(55, GpuThermalCounterReader.BusiestEnginePercent(items));
    }

    [Fact]
    public void BusiestEngineIsClampedAndEmptyIsUnknown()
    {
        Assert.Null(GpuThermalCounterReader.BusiestEnginePercent([]));
        Assert.Equal(100, GpuThermalCounterReader.BusiestEnginePercent([("pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 140)]));
    }

    [Fact]
    public void InstanceNamesYieldProcessIdAndEngineType()
    {
        Assert.Equal(25976, GpuThermalCounterReader.ProcessIdFromInstanceName("pid_25976_luid_0x00000000_0x0000f50d_phys_0_eng_0_engtype_3D"));
        Assert.Null(GpuThermalCounterReader.ProcessIdFromInstanceName("luid_0x00000000_0x0000f50d_phys_0"));
        Assert.Null(GpuThermalCounterReader.ProcessIdFromInstanceName("pid_0_luid_0x0_phys_0"));
        Assert.Null(GpuThermalCounterReader.ProcessIdFromInstanceName(""));
        Assert.Equal("VideoDecode", GpuThermalCounterReader.EngineTypeFromInstanceName("pid_7_luid_0x0_0x1_phys_0_eng_5_engtype_VideoDecode"));
        Assert.Null(GpuThermalCounterReader.EngineTypeFromInstanceName("pid_7_luid_0x0_0x1_phys_0"));
    }

    [Fact]
    public void PerProcessRowsKeepBusiestEngineAndSumMemoryAcrossAdapters()
    {
        var engines = new List<(string, double)>
        {
            ("pid_100_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 42.5),
            ("pid_100_luid_0x0_0x1_phys_0_eng_1_engtype_Copy", 0.4),
            ("pid_100_luid_0x0_0x2_phys_0_eng_0_engtype_3D", 12),
            ("pid_200_luid_0x0_0x1_phys_0_eng_5_engtype_VideoDecode", 80),
            ("pid_200_luid_0x0_0x1_phys_0_eng_5_engtype_VideoDecode", 0.2),
        };
        var dedicated = new List<(string, double)>
        {
            ("pid_100_luid_0x0_0x1_phys_0", 1024),
            ("pid_100_luid_0x0_0x2_phys_0", 512),
            ("pid_200_luid_0x0_0x1_phys_0", double.NaN),
            ("luid_0x0_0x1_phys_0", 999999),
        };
        var shared = new List<(string, double)> { ("pid_100_luid_0x0_0x1_phys_0", 64) };

        var rows = GpuThermalCounterReader.AggregatePerProcess(engines, dedicated, shared);

        Assert.Equal(2, rows.Count);
        var first = rows[0];
        Assert.Equal(200, first.ProcessId);
        Assert.Equal(80, first.GpuPercent);
        Assert.Null(first.DedicatedBytes);
        Assert.Equal(["VideoDecode"], first.Engines);
        var second = rows[1];
        Assert.Equal(100, second.ProcessId);
        Assert.Equal(42.5, second.GpuPercent);
        Assert.Equal(1536UL, second.DedicatedBytes);
        Assert.Equal(64UL, second.SharedBytes);
        Assert.Equal(2, second.Engines.Count);
    }

    [Fact]
    public void MemoryOnlyProcessesKeepAnUnknownShare()
    {
        var rows = GpuThermalCounterReader.AggregatePerProcess(null,
            [("pid_9_luid_0x0_0x1_phys_0", 2048)], null);

        var row = Assert.Single(rows);
        Assert.Equal(9, row.ProcessId);
        Assert.Null(row.GpuPercent);
        Assert.Equal(2048UL, row.DedicatedBytes);
        Assert.Empty(row.Engines);
        Assert.Empty(GpuThermalCounterReader.AggregatePerProcess(null, null, null));
    }

    [Fact]
    public void LiveReaderReturnsPlausibleValuesOrNothing()
    {
        using var reader = new GpuThermalCounterReader();
        reader.Read();
        Thread.Sleep(1100);
        var reading = reader.Read();
        Assert.True(reading.GpuPercent is null or (>= 0 and <= 100));
        Assert.True(reading.ThermalZoneCelsius is null or (> 0 and < 125));
        Assert.True(reading.GpuDedicatedLimitBytes is null or > 0);
        Assert.All(reading.Processes ?? [], row =>
        {
            Assert.True(row.ProcessId > 0);
            Assert.True(row.GpuPercent is null or (>= 0 and <= 100));
        });
    }
}
