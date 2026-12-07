using System.Runtime.InteropServices;

namespace Downpour_Desktop.Visuals;

/// <summary>One analyzed frame of speaker audio, shaped like the values the native scenes draw from.</summary>
internal sealed class VisualFrame
{
    public const int BandCount = 64;
    public const int WaveformPoints = 256;

    public float Level;
    public float Peak;
    public float Rms;
    public float LevelLeft;
    public float LevelRight;
    public float StereoWidth;
    public float Correlation;
    public float Sub;
    public float Bass;
    public float Mid;
    public float Treble;
    public float Air;
    public float Pulse;
    public float BeatStrength;
    public bool Beat;
    public bool Kick;
    public bool Snare;
    public bool Hat;
    public float KickEnv;
    public float SnareEnv;
    public float HatEnv;
    public float Centroid;
    public float Flatness;
    public float Flux;
    public float Tempo;
    public int BeatIndex;
    public double Clock;
    public readonly float[] Bands = new float[BandCount];
    public readonly float[] Peaks = new float[BandCount];
    public readonly float[] Waveform = new float[WaveformPoints];
    public readonly float[] WaveformRight = new float[WaveformPoints];

    public float Energy => MathF.Max(Bass, MathF.Max(Mid, Treble));

    /// <summary>Band value sampled on a 0..1 axis, handy for shapes that span the scene.</summary>
    public float BandAt(float fraction)
    {
        int index = (int)(Math.Clamp(fraction, 0f, 0.9999f) * BandCount);
        return Bands[index];
    }
}

/// <summary>A source of mono float samples for the analyzer.</summary>
internal interface IAudioSource : IDisposable
{
    string Label { get; }
    int SampleRate { get; }
    string? Error { get; }
    bool IsDemo { get; }
    bool Start();
    /// <summary>Fill with the most recent stereo samples ending now (zeros when capturing nothing).</summary>
    void Read(Span<float> left, Span<float> right, double clockSeconds);
}

/// <summary>
/// Captures every active speaker with WASAPI loopback (never a microphone), one background thread per output, and
/// follows whichever output is actually playing. The screen showing the visuals often has no speakers and Windows may
/// route Spotify to a different monitor or DAC, so tapping only the default endpoint can record silence all night.
/// </summary>
internal sealed class LoopbackAudioSource : IAudioSource
{
    private static readonly Guid IeeeFloatSubFormat = new("00000003-0000-0010-8000-00AA00389B71");
    private static readonly Guid PkeyDeviceFriendlyName = new("a45c254e-df1c-4efd-8020-67d146a850e0");

    private readonly List<Tap> _taps = new();
    private Tap? _active;
    private int _switchFrames;

    public string Label { get; private set; } = "speaker loopback";
    public int SampleRate { get; private set; } = 48000;
    public string? Error { get; private set; }
    public bool IsDemo => false;
    public int OutputCount => _taps.Count;

    public bool Start()
    {
        try
        {
            var enumerator = (IMMDeviceEnumerator)new MMDeviceEnumeratorComObject();
            int hr = enumerator.EnumAudioEndpoints(0 /* render */, 1 /* active */, out var collectionPtr);
            if (hr != 0 || collectionPtr == IntPtr.Zero) return Fail($"no audio outputs (0x{hr:X8})");

            var collection = (IMMDeviceCollection)Marshal.GetObjectForIUnknown(collectionPtr);
            Marshal.Release(collectionPtr);
            try
            {
                collection.GetCount(out var count);
                if (count == 0) return Fail("no active audio outputs");

                for (uint i = 0; i < count; i++)
                {
                    if (collection.Item(i, out var device) != 0 || device is null) continue;
                    var tap = new Tap(device, FriendlyName(device), i + 1);
                    if (tap.Start()) _taps.Add(tap);
                    else tap.Dispose();
                }
            }
            finally
            {
                if (Marshal.IsComObject(collection)) Marshal.ReleaseComObject(collection);
            }

            if (_taps.Count == 0) return Fail("loopback unavailable on every output");

            // Let the captures deliver a first block so the active output is chosen from real levels.
            for (int wait = 0; wait < 120; wait++)
            {
                bool any = false;
                foreach (var tap in _taps) any |= tap.BufferCount > 0;
                if (any) break;
                Thread.Sleep(10);
            }

            Tap first = _taps[0];
            float firstRms = first.RecentRms();
            foreach (var tap in _taps)
            {
                float rms = tap.RecentRms();
                if (rms > firstRms)
                {
                    first = tap;
                    firstRms = rms;
                }
            }
            _active = first;
            SampleRate = first.SampleRate;
            Label = first.DisplayName;
            return true;
        }
        catch (Exception ex)
        {
            return Fail(ex.Message);
        }
    }

    private bool Fail(string message)
    {
        Error = message;
        Stop();
        return false;
    }

    public void Read(Span<float> left, Span<float> right, double clockSeconds)
    {
        if (_taps.Count == 0)
        {
            left.Clear();
            right.Clear();
            return;
        }

        Tap? loudest = null;
        float loudestRms = 0f;
        foreach (var tap in _taps)
        {
            float rms = tap.RecentRms();
            if (rms > loudestRms)
            {
                loudest = tap;
                loudestRms = rms;
            }
        }

        if (_active is null || !_taps.Contains(_active)) _active = loudest ?? _taps[0];
        float activeRms = _active.RecentRms();
        // Only leave an output that has actually gone silent; quiet passages must not hand the show to a noisy line.
        if (activeRms < 0.004f && loudest is not null && loudest != _active &&
            loudestRms > MathF.Max(activeRms * 1.8f, 0.01f))
        {
            if (++_switchFrames >= 24) // ~0.4 s at 60 fps
            {
                _active = loudest;
                _switchFrames = 0;
            }
        }
        else
        {
            _switchFrames = 0;
        }

        _active.Read(left, right);
        Label = _active.DisplayName;
        SampleRate = _active.SampleRate;
    }

    public void Stop()
    {
        foreach (var tap in _taps) tap.Dispose();
        _taps.Clear();
        _active = null;
        _switchFrames = 0;
    }

    public void Dispose() => Stop();

    private static string FriendlyName(IMMDevice device)
    {
        IntPtr storePtr = IntPtr.Zero;
        try
        {
            if (device.OpenPropertyStore(0 /* STGM_READ */, out storePtr) != 0 || storePtr == IntPtr.Zero) return "";
            var store = (IPropertyStore)Marshal.GetObjectForIUnknown(storePtr);
            try
            {
                var key = new PropertyKey { FormatId = PkeyDeviceFriendlyName, PropertyId = 14 };
                var value = default(PropVariant);
                if (store.GetValue(ref key, ref value) != 0) return "";
                string name = "";
                try
                {
                    if (value.VariantType == 31 /* VT_LPWSTR */ && value.Pointer != IntPtr.Zero)
                        name = Marshal.PtrToStringUni(value.Pointer) ?? "";
                }
                finally
                {
                    PropVariantClear(ref value); // owns a CoTaskMem string
                }
                return name;
            }
            finally
            {
                if (Marshal.IsComObject(store)) Marshal.ReleaseComObject(store);
            }
        }
        catch (Exception)
        {
            return "";
        }
        finally
        {
            if (storePtr != IntPtr.Zero) Marshal.Release(storePtr);
        }
    }

    /// <summary>One output device: client, capture thread and its own ring buffer.</summary>
    private sealed class Tap : IDisposable
    {
        private const int RingSize = 16384;
        private const int ShareModeShared = 0;
        private const int StreamFlagsLoopback = 0x00020000;
        // 100-ns units. Shared-mode loopback delivers packets at the engine period; a short requested buffer keeps
        // that period (and therefore the age of the newest packet) at tens of milliseconds instead of a tenth of a
        // second. Drivers that refuse 20 ms are retried at 50 ms and then the old 100 ms.
        private static readonly long[] BufferDurations = [200_000, 500_000, 1_000_000];

        private readonly IMMDevice _device;
        private readonly object _gate = new();
        private readonly float[] _ringL = new float[RingSize];
        private readonly float[] _ringR = new float[RingSize];
        private int _write;
        private int _count;
        private Thread? _thread;
        private volatile bool _running;
        private IAudioClient? _client;
        private IAudioCaptureClient? _capture;
        private int _channels = 2;
        private bool _floatSamples = true;
        private int _bitsPerSample = 32;

        public Tap(IMMDevice device, string name, uint index)
        {
            _device = device;
            DisplayName = string.IsNullOrWhiteSpace(name) ? $"output {index} loopback" : $"{name} loopback";
        }

        public string DisplayName { get; }
        public int SampleRate { get; private set; } = 48000;
        public string? Error { get; private set; }

        public int BufferCount
        {
            get { lock (_gate) return _count; }
        }

        public bool Start()
        {
            try
            {
                var iid = typeof(IAudioClient).GUID;
                int hr = _device.Activate(ref iid, 23 /* CLSCTX_ALL */, IntPtr.Zero, out var clientObject);
                if (hr != 0 || clientObject is not IAudioClient client) return Fail($"audio client unavailable (0x{hr:X8})");
                _client = client;

                hr = client.GetMixFormat(out var formatPtr);
                if (hr != 0 || formatPtr == IntPtr.Zero) return Fail($"no mix format (0x{hr:X8})");
                try
                {
                    if (!ReadFormat(formatPtr, out var formatError)) return Fail(formatError!);
                    bool initialized = false;
                    foreach (long duration in BufferDurations)
                    {
                        hr = client.Initialize(ShareModeShared, StreamFlagsLoopback, duration, 0, formatPtr, IntPtr.Zero);
                        if (hr == 0)
                        {
                            initialized = true;
                            break;
                        }
                        if (duration == BufferDurations[^1]) break;
                        // A failed Initialize leaves this client unusable; use a fresh one for the next buffer size.
                        if (Marshal.IsComObject(client)) Marshal.ReleaseComObject(client);
                        _client = null;
                        hr = _device.Activate(ref iid, 23 /* CLSCTX_ALL */, IntPtr.Zero, out clientObject);
                        if (hr != 0 || clientObject is not IAudioClient replacement)
                            return Fail($"audio client unavailable after low-latency init (0x{hr:X8})");
                        client = replacement;
                        _client = replacement;
                    }
                    if (!initialized) return Fail($"loopback initialize failed (0x{hr:X8})");
                }
                finally
                {
                    Marshal.FreeCoTaskMem(formatPtr);
                }

                var captureIid = typeof(IAudioCaptureClient).GUID;
                hr = client.GetService(ref captureIid, out var capturePtr);
                if (hr != 0 || capturePtr == IntPtr.Zero) return Fail($"capture service unavailable (0x{hr:X8})");
                _capture = (IAudioCaptureClient)Marshal.GetObjectForIUnknown(capturePtr);
                Marshal.Release(capturePtr);

                hr = client.Start();
                if (hr != 0) return Fail($"capture start failed (0x{hr:X8})");

                _running = true;
                _thread = new Thread(CaptureLoop)
                {
                    IsBackground = true,
                    Name = $"DownpourVisualsAudio-{DisplayName}",
                    // Keep the capture thread waking promptly while the UI thread is drawing a fullscreen frame.
                    Priority = ThreadPriority.AboveNormal,
                };
                _thread.Start();
                return true;
            }
            catch (Exception ex)
            {
                return Fail(ex.Message);
            }
        }

        private bool Fail(string message)
        {
            Error = message;
            Stop();
            return false;
        }

        private bool ReadFormat(IntPtr formatPtr, out string? error)
        {
            var format = Marshal.PtrToStructure<WAVEFORMATEX>(formatPtr);
            _channels = Math.Max(1, (int)format.nChannels);
            if (format.nSamplesPerSec >= 8000) SampleRate = (int)format.nSamplesPerSec;
            _bitsPerSample = format.wBitsPerSample;
            ushort tag = format.wFormatTag;
            if (tag == 0xFFFE && format.cbSize >= 22)
            {
                var subFormat = Marshal.PtrToStructure<Guid>(formatPtr + 24);
                tag = subFormat == IeeeFloatSubFormat ? (ushort)3 : (ushort)1;
            }
            _floatSamples = tag == 3 && _bitsPerSample == 32;
            if (!_floatSamples && !(tag == 1 && _bitsPerSample == 16))
            {
                error = $"unsupported sample format (tag {tag}, {_bitsPerSample}-bit)";
                return false;
            }
            error = null;
            return true;
        }

        private void CaptureLoop()
        {
            var capture = _capture;
            if (capture is null) return;
            try
            {
                while (_running)
                {
                    if (capture.GetNextPacketSize(out var packetFrames) != 0 || packetFrames == 0)
                    {
                        Thread.Sleep(1);
                        continue;
                    }
                    while (packetFrames > 0 && _running)
                    {
                        if (capture.GetBuffer(out var data, out var frames, out var flags, out _, out _) != 0 || frames == 0)
                            break;
                        try
                        {
                            if ((flags & 2 /* silent */) == 0 && data != IntPtr.Zero)
                                Append(data, (int)frames);
                        }
                        finally
                        {
                            capture.ReleaseBuffer(frames);
                        }
                        if (capture.GetNextPacketSize(out packetFrames) != 0) break;
                    }
                    Thread.Sleep(1);
                }
            }
            catch (Exception ex)
            {
                Error = ex.Message;
                _running = false;
            }
        }

        private void Append(IntPtr data, int frames)
        {
            int capacity = Math.Min(frames, 1024);
            Span<float> left = stackalloc float[capacity];
            Span<float> right = stackalloc float[capacity];
            int offset = 0;
            while (offset < frames)
            {
                int chunk = Math.Min(frames - offset, capacity);
                for (int i = 0; i < chunk; i++)
                {
                    int sampleIndex = (offset + i) * _channels;
                    // Channel 0/1 are left/right on every shared-mode mix format; mono duplicates.
                    float first = ReadSample(data, sampleIndex);
                    float second = _channels > 1 ? ReadSample(data, sampleIndex + 1) : first;
                    left[i] = first;
                    right[i] = second;
                }
                lock (_gate)
                {
                    for (int i = 0; i < chunk; i++)
                    {
                        _ringL[_write] = left[i];
                        _ringR[_write] = right[i];
                        _write = (_write + 1) % RingSize;
                    }
                    _count = Math.Min(RingSize, _count + chunk);
                }
                offset += chunk;
            }
        }

        private float ReadSample(IntPtr data, int sampleIndex)
        {
            if (_floatSamples) return Marshal.PtrToStructure<float>(data + sampleIndex * 4);
            short raw = Marshal.PtrToStructure<short>(data + sampleIndex * 2);
            return raw / 32768f;
        }

        public float RecentRms()
        {
            lock (_gate)
            {
                int take = Math.Min(_count, 1024);
                if (take == 0) return 0f;
                int start = (_write - take + RingSize) % RingSize;
                double sum = 0;
                for (int i = 0; i < take; i++)
                {
                    int index = (start + i) % RingSize;
                    float l = _ringL[index];
                    float r = _ringR[index];
                    sum += (l * l + r * r) * 0.5;
                }
                return (float)Math.Sqrt(sum / take);
            }
        }

        public void Read(Span<float> left, Span<float> right)
        {
            lock (_gate)
            {
                int available = Math.Min(_count, Math.Min(left.Length, right.Length));
                int start = (_write - available + RingSize) % RingSize;
                for (int i = 0; i < available; i++)
                {
                    int index = (start + i) % RingSize;
                    left[i] = _ringL[index];
                    right[i] = _ringR[index];
                }
                left[available..].Clear();
                right[available..].Clear();
            }
        }

        public void Stop()
        {
            _running = false;
            try { _client?.Stop(); } catch (Exception) { /* ignoring a stopped client is fine */ }
            var thread = _thread;
            _thread = null;
            if (thread is not null && thread.IsAlive) thread.Join(500);
            if (_capture is not null && Marshal.IsComObject(_capture)) Marshal.ReleaseComObject(_capture);
            if (_client is not null && Marshal.IsComObject(_client)) Marshal.ReleaseComObject(_client);
            _capture = null;
            _client = null;
        }

        public void Dispose()
        {
            Stop();
            if (_device is not null && Marshal.IsComObject(_device)) Marshal.ReleaseComObject(_device);
        }
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ole32.dll")]
    private static extern int PropVariantClear(ref PropVariant value);

    [StructLayout(LayoutKind.Explicit)]
    private struct PropVariant
    {
        [FieldOffset(0)] public ushort VariantType;
        [FieldOffset(8)] public IntPtr Pointer;
        // PROPVARIANT is 24 bytes on x64 (the union holds 16-byte DECIMALs); declaring less lets native
        // code write past the struct and corrupts the caller's stack.
        [FieldOffset(16)] private long _reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PropertyKey
    {
        public Guid FormatId;
        public uint PropertyId;
    }

    [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
    private class MMDeviceEnumeratorComObject { }

    [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceEnumerator
    {
        int EnumAudioEndpoints(int dataFlow, int stateMask, out IntPtr devices);
        int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice endpoint);
        int GetDevice([MarshalAs(UnmanagedType.LPWStr)] string id, out IMMDevice device);
        int RegisterEndpointNotificationCallback(IntPtr client);
        int UnregisterEndpointNotificationCallback(IntPtr client);
    }

    [ComImport, Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceCollection
    {
        int GetCount(out uint count);
        int Item(uint index, out IMMDevice device);
    }

    [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDevice
    {
        int Activate(ref Guid iid, int clsCtx, IntPtr activationParams, [MarshalAs(UnmanagedType.IUnknown)] out object iface);
        int OpenPropertyStore(int access, out IntPtr properties);
        int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id);
        int GetState(out int state);
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore
    {
        int GetCount(out uint count);
        int GetAt(uint index, out PropertyKey key);
        int GetValue(ref PropertyKey key, ref PropVariant value);
        int SetValue(ref PropertyKey key, ref PropVariant value);
        int Commit();
    }

    [ComImport, Guid("1CB9AD4C-DBFA-4C32-B178-C2F568A703B2"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioClient
    {
        int Initialize(int shareMode, int streamFlags, long bufferDuration, long periodicity, IntPtr format, IntPtr sessionGuid);
        int GetBufferSize(out uint frames);
        int GetStreamLatency(out long latency);
        int GetCurrentPadding(out uint frames);
        int IsFormatSupported(int shareMode, IntPtr format, out IntPtr closest);
        int GetMixFormat(out IntPtr format);
        int GetDevicePeriod(out long defaultPeriod, out long minimumPeriod);
        int Start();
        int Stop();
        int Reset();
        int SetEventHandle(IntPtr handle);
        int GetService(ref Guid iid, out IntPtr service);
    }

    [ComImport, Guid("C8ADBD64-E71E-48A0-A4DE-185C395CD317"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioCaptureClient
    {
        int GetBuffer(out IntPtr data, out uint frames, out int flags, out long devicePosition, out long qpcPosition);
        int ReleaseBuffer(uint frames);
        int GetNextPacketSize(out uint frames);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 2)]
    private struct WAVEFORMATEX
    {
        public ushort wFormatTag;
        public ushort nChannels;
        public uint nSamplesPerSec;
        public uint nAvgBytesPerSec;
        public ushort nBlockAlign;
        public ushort wBitsPerSample;
        public ushort cbSize;
    }
}

/// <summary>Generated music so the native scenes still move when loopback cannot be opened.</summary>
internal sealed class DemoAudioSource : IAudioSource
{
    public string Label => "demo track";
    public int SampleRate => 48000;
    public string? Error => null;
    public bool IsDemo => true;

    public bool Start() => true;

    public void Read(Span<float> left, Span<float> right, double clockSeconds)
    {
        const double rate = 48000.0;
        double beat = 60.0 / 96.0;
        int count = Math.Min(left.Length, right.Length);
        double start = clockSeconds - count / rate;
        for (int i = 0; i < count; i++)
        {
            double t = start + i / rate;
            double kickPhase = t % beat / beat;
            double kick = Math.Sin(2 * Math.PI * (46.0 + 90.0 * Math.Exp(-kickPhase * 14.0)) * t)
                          * Math.Exp(-kickPhase * 9.0) * 0.9;
            double hatPhase = t % (beat * 0.5) / (beat * 0.5);
            double hat = (Random.Shared.NextDouble() * 2 - 1) * Math.Exp(-hatPhase * 110.0) * 0.07;
            double root = new[] { 55.0, 82.41, 65.41, 49.0 }[(int)(t / (beat * 4.0)) % 4];
            double chord = 0.13 * (Math.Sin(2 * Math.PI * root * 4 * t)
                                   + 0.8 * Math.Sin(2 * Math.PI * root * 6.3 * t)
                                   + 0.6 * Math.Sin(2 * Math.PI * root * 7.5 * t));
            // A slightly detuned pad per side so the demo track has real width and correlation movement.
            double padLeft = 0.05 * Math.Sin(2 * Math.PI * root * 2.0 * t);
            double padRight = 0.05 * Math.Sin(2 * Math.PI * root * 2.01 * t + 0.7);
            left[i] = (float)Math.Clamp(kick + hat + chord + padLeft, -1.0, 1.0);
            right[i] = (float)Math.Clamp(kick + hat + chord * 0.96 + padRight, -1.0, 1.0);
        }
    }

    public void Stop() { }
    public void Dispose() { }
}

/// <summary>
/// FFT + envelope analyzer: 64 log-spaced bands with adaptive gain, spectral centroid/flatness, five region
/// envelopes, spectral-flux beat detection, kick/snare/hat classification, tempo estimation and a 256-point
/// waveform. Attack and release times are fast enough to feel immediate at 60 fps.
/// </summary>
internal sealed class VisualAudioAnalyzer
{
    private const int FftSize = 2048;
    private const float MinDb = -74f;
    private const float MaxDb = -3f;

    private readonly float[] _re = new float[FftSize];
    private readonly float[] _im = new float[FftSize];
    private readonly float[] _window = new float[FftSize];
    private readonly float[] _sampleWindow = new float[FftSize];
    private readonly float[] _rightWindow = new float[FftSize];
    private readonly (int Start, int End)[] _slices = new (int, int)[VisualFrame.BandCount];
    private readonly float[] _bandEnv = new float[VisualFrame.BandCount];
    private readonly float[] _visualBands = new float[VisualFrame.BandCount];
    private readonly float[] _peaks = new float[VisualFrame.BandCount];
    private readonly float[] _agc = new float[VisualFrame.BandCount];
    private readonly float[] _floor = new float[VisualFrame.BandCount];
    private readonly float[] _prevNorm = new float[VisualFrame.BandCount];
    private readonly float[] _regionEnv = new float[5];
    private readonly double[] _beats = new double[12];
    private readonly VisualFrame _frame = new();
    private int _beatCursor;
    private int _beatFilled;
    private int _subEnd;
    private int _bassEnd;
    private int _midEnd;
    private int _airStart;
    private float _level;
    private float _levelLeft;
    private float _levelRight;
    private float _peak;
    private float _rms;
    private float _width;
    private float _correlation;
    private float _fluxAverage = 0.02f;
    private float _fluxDeviation = 0.02f;
    private float _bassFluxAvg = 0.01f;
    private float _midFluxAvg = 0.01f;
    private float _airFluxAvg = 0.01f;
    private double _lastBeatClock = -10.0;
    private double _lastHatClock = -10.0;
    private float _beatAge = 10f;
    private float _kickAge = 10f;
    private float _snareAge = 10f;
    private float _hatAge = 10f;
    private float _tempo = 120f;
    private float _centroid = 0.3f;
    private float _flatness = 0.15f;
    private int _beatIndex;
    private double _clock;

    public VisualAudioAnalyzer(int sampleRate)
    {
        int rate = Math.Max(8000, sampleRate);
        // A half-cosine that rises toward the newest sample. A symmetric Hann window puts its peak on audio that is
        // already ~21 ms old and multiplies the newest few milliseconds by almost zero; on a live show that reads as
        // visual lag. This window still resolves the same 43 ms spectrum but gives the freshest audio the most weight,
        // so attacks reach the bands on the next frame while decays stay smooth.
        for (int i = 0; i < FftSize; i++) _window[i] = (float)(0.5 - 0.5 * Math.Cos(Math.PI * i / (FftSize - 1)));

        double nyquist = rate / 2.0;
        double top = Math.Min(16000.0, nyquist * 0.95);
        double low = 30.0;
        var edges = new double[VisualFrame.BandCount + 1];
        for (int i = 0; i <= VisualFrame.BandCount; i++)
            edges[i] = low * Math.Pow(top / low, i / (double)VisualFrame.BandCount);

        for (int band = 0; band < VisualFrame.BandCount; band++)
        {
            int start = Math.Max(1, (int)Math.Floor(edges[band] / nyquist * (FftSize / 2)));
            int end = Math.Max(start + 1, (int)Math.Ceiling(edges[band + 1] / nyquist * (FftSize / 2)));
            _slices[band] = (start, Math.Min(FftSize / 2, end));
        }

        _subEnd = Math.Max(1, Array.FindIndex(edges, e => e >= 65.0));
        _bassEnd = Math.Max(_subEnd + 1, Array.FindIndex(edges, e => e >= 250.0));
        _midEnd = Math.Max(_bassEnd + 1, Array.FindIndex(edges, e => e >= 2500.0));
        _airStart = Math.Max(_midEnd + 1, Array.FindIndex(edges, e => e >= 9000.0));
    }

    public VisualFrame Analyze(ReadOnlySpan<float> left, ReadOnlySpan<float> right, double dt)
    {
        dt = Math.Max(1e-4, dt);
        _clock += dt;
        _beatAge = Math.Min(10f, _beatAge + (float)dt);
        _kickAge = Math.Min(10f, _kickAge + (float)dt);
        _snareAge = Math.Min(10f, _snareAge + (float)dt);
        _hatAge = Math.Min(10f, _hatAge + (float)dt);

        _sampleWindow.AsSpan().Clear();
        _rightWindow.AsSpan().Clear();
        int copy = Math.Min(Math.Min(left.Length, right.Length), FftSize);
        int windowOffset = FftSize - copy;
        double sideSquares = 0;
        double leftSquares = 0;
        double rightSquares = 0;
        double cross = 0;
        for (int i = 0; i < copy; i++)
        {
            float l = left[left.Length - copy + i];
            float r = right[right.Length - copy + i];
            _sampleWindow[windowOffset + i] = (l + r) * 0.5f;
            _rightWindow[windowOffset + i] = r;
            double side = (l - r) * 0.5;
            sideSquares += side * side;
            leftSquares += l * l;
            rightSquares += r * r;
            cross += l * r;
        }

        double sumSquares = 0;
        float samplePeak = 0f;
        for (int i = 0; i < FftSize; i++)
        {
            double value = _sampleWindow[i];
            sumSquares += value * value;
            float magnitude = MathF.Abs((float)value);
            if (magnitude > samplePeak) samplePeak = magnitude;
            _re[i] = (float)(value * _window[i]);
            _im[i] = 0f;
        }
        _rms = (float)Math.Sqrt(sumSquares / FftSize);

        // Stereo image: width is side energy against mid, correlation is the L/R cosine.
        float sideRms = (float)Math.Sqrt(sideSquares / Math.Max(1, copy));
        float widthTarget = Math.Clamp(sideRms / MathF.Max(_rms, 0.01f) * 1.5f, 0f, 1f);
        _width += (widthTarget - _width) * 0.08f;
        float correlation = leftSquares > 1e-9 && rightSquares > 1e-9
            ? (float)(cross / Math.Sqrt(leftSquares * rightSquares))
            : 0f;
        _correlation += (Math.Clamp(correlation, -1f, 1f) - _correlation) * 0.08f;

        Fft(_re, _im);

        float peakAlpha = 1f - MathF.Exp((float)(-dt / (samplePeak > _peak ? 0.0015 : 0.35)));
        _peak = Math.Clamp(_peak + (samplePeak - _peak) * peakAlpha, 0f, 1f);

        Span<float> norm = stackalloc float[VisualFrame.BandCount];
        for (int band = 0; band < VisualFrame.BandCount; band++)
        {
            var (start, end) = _slices[band];
            float peak = 0f;
            for (int bin = start; bin < end; bin++)
            {
                float magnitude = MathF.Sqrt(_re[bin] * _re[bin] + _im[bin] * _im[bin]) * (2f / FftSize);
                if (magnitude > peak) peak = magnitude;
            }
            float db = 20f * MathF.Log10(peak + 1e-9f);
            norm[band] = Math.Clamp((db - MinDb) / (MaxDb - MinDb), 0f, 1f);
        }

        // Spectral centroid (perceptual brightness) and flatness (noisy vs tonal) over the whole band.
        double magnitudeSum = 0;
        double weighted = 0;
        double logSum = 0;
        int halfBins = FftSize / 2;
        for (int bin = 1; bin < halfBins; bin++)
        {
            float magnitude = MathF.Sqrt(_re[bin] * _re[bin] + _im[bin] * _im[bin]);
            magnitudeSum += magnitude;
            weighted += magnitude * bin;
            logSum += Math.Log(magnitude + 1e-6);
        }
        float centroid = magnitudeSum > 1e-6 ? (float)(weighted / magnitudeSum / halfBins) : 0f;
        float flatness = magnitudeSum > 1e-6
            ? (float)Math.Exp(logSum / (halfBins - 1)) / (float)(magnitudeSum / (halfBins - 1))
            : 0f;
        _centroid += (Math.Clamp(centroid * 2.6f, 0f, 1f) - _centroid) * 0.1f;
        _flatness += (Math.Clamp(flatness * 14f, 0f, 1f) - _flatness) * 0.08f;

        // Adaptive gain: subtract a slow baseline and normalise against the recent peak so quiet bands still
        // move, while a loud band cannot flatten everything around it.
        float gainDecay = MathF.Exp((float)(-dt / 7.0));
        float floorAlpha = 1f - MathF.Exp((float)(-dt / 2.5));
        float attack = 1f - MathF.Exp((float)(-dt / 0.005));
        float release = 1f - MathF.Exp((float)(-dt / 0.20));
        for (int band = 0; band < VisualFrame.BandCount; band++)
        {
            float raw = norm[band];
            _agc[band] = MathF.Max(raw, _agc[band] * gainDecay);
            _floor[band] += (raw - _floor[band]) * floorAlpha;
            float shaped = Math.Clamp(
                (raw - _floor[band] * 0.6f) / MathF.Max(0.4f, _agc[band] - _floor[band] * 0.6f), 0f, 1f);
            shaped = MathF.Pow(shaped, 0.85f);
            float alpha = shaped > _bandEnv[band] ? attack : release;
            _bandEnv[band] += (shaped - _bandEnv[band]) * alpha;
        }
        for (int band = 0; band < VisualFrame.BandCount; band++)
        {
            float below = _bandEnv[Math.Max(0, band - 1)];
            float above = _bandEnv[Math.Min(VisualFrame.BandCount - 1, band + 1)];
            _visualBands[band] = Math.Clamp(_bandEnv[band] * 0.74f + (below + above) * 0.13f, 0f, 1f);
            _frame.Bands[band] = _visualBands[band];
            _peaks[band] = MathF.Max(_peaks[band] - (float)dt * 0.55f, _visualBands[band]);
            _frame.Peaks[band] = _peaks[band];
        }

        // Soft, monotonic level curve instead of a hard clip: mastered music sits near -14 dBFS RMS.
        float instant = 1f - MathF.Exp(-_rms * 9f);
        float levelAlpha = 1f - MathF.Exp((float)(-dt / (instant > _level ? 0.008 : 0.24)));
        _level = Math.Clamp(_level + (instant - _level) * levelAlpha, 0f, 1f);
        float leftInstant = 1f - MathF.Exp(-(float)Math.Sqrt(leftSquares / Math.Max(1, copy)) * 9f);
        float rightInstant = 1f - MathF.Exp(-(float)Math.Sqrt(rightSquares / Math.Max(1, copy)) * 9f);
        _levelLeft = Math.Clamp(_levelLeft + (leftInstant - _levelLeft) * levelAlpha, 0f, 1f);
        _levelRight = Math.Clamp(_levelRight + (rightInstant - _levelRight) * levelAlpha, 0f, 1f);

        // Spectral-flux onset detection with per-region flux so hits can be classified.
        float flux = 0f;
        float bassFlux = 0f;
        float midFlux = 0f;
        float airFlux = 0f;
        for (int band = 0; band < VisualFrame.BandCount; band++)
        {
            float rise = norm[band] - _prevNorm[band];
            if (rise > 0f)
            {
                flux += rise;
                if (band < _bassEnd) bassFlux += rise;
                else if (band < _midEnd) midFlux += rise;
                else airFlux += rise;
            }
            _prevNorm[band] = norm[band];
        }
        flux /= VisualFrame.BandCount;
        bassFlux /= Math.Max(1, _bassEnd);
        midFlux /= Math.Max(1, _midEnd - _bassEnd);
        airFlux /= Math.Max(1, VisualFrame.BandCount - _midEnd);

        _fluxAverage += (flux - _fluxAverage) * 0.08f;
        _fluxDeviation += (MathF.Abs(flux - _fluxAverage) - _fluxDeviation) * 0.08f;
        _bassFluxAvg += (bassFlux - _bassFluxAvg) * 0.06f;
        _midFluxAvg += (midFlux - _midFluxAvg) * 0.06f;
        _airFluxAvg += (airFlux - _airFluxAvg) * 0.06f;

        bool beat = false;
        float strength = 0f;
        float threshold = _fluxAverage + MathF.Max(0.012f, _fluxDeviation * 1.6f);
        if (flux > threshold && _clock - _lastBeatClock >= 0.12)
        {
            beat = true;
            strength = Math.Clamp((flux - _fluxAverage) / MathF.Max(_fluxAverage, 0.02f), 0f, 1f);
            _lastBeatClock = _clock;
            _beatAge = 0f;
            _beatIndex++;
            _beats[_beatCursor] = _clock;
            _beatCursor = (_beatCursor + 1) % _beats.Length;
            _beatFilled = Math.Min(_beats.Length, _beatFilled + 1);
            UpdateTempo();
        }

        bool kick = beat && bassFlux > _bassFluxAvg * 1.25f;
        bool snare = beat && midFlux > _midFluxAvg * 1.25f;
        bool hat = airFlux > _airFluxAvg * 1.6f && _clock - _lastHatClock >= 0.08;
        if (kick) _kickAge = 0f;
        if (snare) _snareAge = 0f;
        if (hat)
        {
            _hatAge = 0f;
            _lastHatClock = _clock;
        }

        Span<float> targets = stackalloc float[5]
        {
            MaxBand(norm, 0, _subEnd),
            MaxBand(norm, _subEnd, _bassEnd),
            MaxBand(norm, _bassEnd, _midEnd),
            MaxBand(norm, _midEnd, _airStart),
            MaxBand(norm, _airStart, VisualFrame.BandCount),
        };
        float regionAttack = 1f - MathF.Exp((float)(-dt / 0.008));
        float regionRelease = 1f - MathF.Exp((float)(-dt / 0.32));
        for (int region = 0; region < 5; region++)
        {
            float alpha = targets[region] > _regionEnv[region] ? regionAttack : regionRelease;
            _regionEnv[region] = Math.Clamp(
                _regionEnv[region] + (targets[region] - _regionEnv[region]) * alpha, 0f, 1f);
        }

        _frame.Level = _level;
        _frame.LevelLeft = _levelLeft;
        _frame.LevelRight = _levelRight;
        _frame.StereoWidth = _width;
        _frame.Correlation = _correlation;
        _frame.Peak = _peak;
        _frame.Rms = Math.Clamp(_rms * 3.5f, 0f, 1f);
        _frame.Sub = _regionEnv[0];
        _frame.Bass = _regionEnv[1];
        _frame.Mid = _regionEnv[2];
        _frame.Treble = MathF.Max(_regionEnv[3], _regionEnv[4] * 0.8f);
        _frame.Air = _regionEnv[4];
        _frame.Beat = beat;
        _frame.Kick = kick;
        _frame.Snare = snare;
        _frame.Hat = hat;
        _frame.KickEnv = MathF.Exp(-MathF.Min(10f, _kickAge) * 7f);
        _frame.SnareEnv = MathF.Exp(-MathF.Min(10f, _snareAge) * 8f);
        _frame.HatEnv = MathF.Exp(-MathF.Min(10f, _hatAge) * 16f);
        _frame.BeatStrength = strength;
        _frame.Pulse = MathF.Exp(-MathF.Min(10f, _beatAge) * 6f);
        _frame.Centroid = _centroid;
        _frame.Flatness = _flatness;
        _frame.Flux = Math.Clamp(flux * 12f, 0f, 1f);
        _frame.Tempo = _tempo;
        _frame.BeatIndex = _beatIndex;
        _frame.Clock = _clock;

        int chunk = Math.Max(1, FftSize / VisualFrame.WaveformPoints);
        for (int i = 0; i < VisualFrame.WaveformPoints; i++)
        {
            float peak = 0f;
            float peakRight = 0f;
            int start = i * chunk;
            for (int j = start; j < start + chunk && j < FftSize; j++)
            {
                float value = _sampleWindow[j];
                if (MathF.Abs(value) > MathF.Abs(peak)) peak = value;
                float rightValue = _rightWindow[j];
                if (MathF.Abs(rightValue) > MathF.Abs(peakRight)) peakRight = rightValue;
            }
            _frame.Waveform[i] = Math.Clamp(peak, -1f, 1f);
            _frame.WaveformRight[i] = Math.Clamp(peakRight, -1f, 1f);
        }
        return _frame;
    }

    private void UpdateTempo()
    {
        Span<double> intervals = stackalloc double[_beats.Length];
        int count = 0;
        for (int i = 0; i < _beatFilled - 1; i++)
        {
            int newer = (_beatCursor - 1 - i + _beats.Length * 2) % _beats.Length;
            int older = (_beatCursor - 2 - i + _beats.Length * 2) % _beats.Length;
            double gap = _beats[newer] - _beats[older];
            if (gap < 0.28 || gap > 1.4) continue;
            intervals[count++] = gap;
        }
        if (count < 3) return;
        for (int i = 1; i < count; i++)
        {
            double value = intervals[i];
            int j = i - 1;
            while (j >= 0 && intervals[j] > value)
            {
                intervals[j + 1] = intervals[j];
                j--;
            }
            intervals[j + 1] = value;
        }
        double median = intervals[count / 2];
        float bpm = (float)Math.Clamp(60.0 / median, 50.0, 190.0);
        _tempo += (bpm - _tempo) * 0.15f;
    }

    private static float MaxBand(ReadOnlySpan<float> values, int start, int end)
    {
        float peak = 0f;
        for (int i = start; i < end && i < values.Length; i++) if (values[i] > peak) peak = values[i];
        return peak;
    }

    private static void Fft(float[] re, float[] im)
    {
        int n = re.Length;
        for (int i = 1, j = 0; i < n; i++)
        {
            int bit = n >> 1;
            for (; (j & bit) != 0; bit >>= 1) j ^= bit;
            j ^= bit;
            if (i < j)
            {
                (re[i], re[j]) = (re[j], re[i]);
                (im[i], im[j]) = (im[j], im[i]);
            }
        }
        for (int len = 2; len <= n; len <<= 1)
        {
            double angle = -2.0 * Math.PI / len;
            float wRe = (float)Math.Cos(angle);
            float wIm = (float)Math.Sin(angle);
            for (int i = 0; i < n; i += len)
            {
                float curRe = 1f, curIm = 0f;
                for (int k = 0; k < len / 2; k++)
                {
                    int a = i + k;
                    int b = a + len / 2;
                    float tRe = re[b] * curRe - im[b] * curIm;
                    float tIm = re[b] * curIm + im[b] * curRe;
                    re[b] = re[a] - tRe;
                    im[b] = im[a] - tIm;
                    re[a] += tRe;
                    im[a] += tIm;
                    float nextRe = curRe * wRe - curIm * wIm;
                    curIm = curRe * wIm + curIm * wRe;
                    curRe = nextRe;
                }
            }
        }
    }
}
