#!/usr/bin/env python3
"""System-output audio analysis for the Spotify-reactive visualizers.

The visualizers react to whatever the machine is playing (Spotify, YouTube, a
game) by tapping the default speaker through WASAPI loopback via SoundCard.
No Spotify account, API key or desktop-client integration is involved.

``SpectrumAnalyzer`` turns raw blocks into :class:`AudioFrame` objects with
log-spaced spectrum bands, bass/mid/treble energy, an overall level, beat
detection and a downsampled waveform for oscilloscope-style scenes.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

import numpy as np

BANDS = 32
WAVEFORM_POINTS = 96
_MIN_DB = -72.0
_MAX_DB = -8.0


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return low if value < low else high if value > high else value


def _mono(block) -> np.ndarray:
    """Flatten a capture block to mono float64."""
    arr = np.asarray(block, dtype=np.float64)
    if arr.ndim > 1:
        arr = arr.mean(axis=1)
    return arr.reshape(-1)


def _downsample(samples: np.ndarray, points: int) -> Tuple[float, ...]:
    """Peak-per-chunk downsample, keeping the sign of the loudest sample."""
    if samples.size == 0 or points <= 0:
        return tuple(0.0 for _ in range(max(0, points)))
    chunk = max(1, samples.size // points)
    usable = chunk * points
    arr = samples[samples.size - usable:].reshape(points, chunk)
    picked = arr[np.arange(points), np.argmax(np.abs(arr), axis=1)]
    return tuple(_clamp(float(v), -1.0, 1.0) for v in picked)


@dataclass(frozen=True)
class AudioFrame:
    """One analyzed frame of system audio."""

    rms: float = 0.0
    level: float = 0.0
    bass: float = 0.0
    mid: float = 0.0
    treble: float = 0.0
    bands: Tuple[float, ...] = ()
    waveform: Tuple[float, ...] = ()
    beat: bool = False
    beat_strength: float = 0.0
    beat_age: float = 10.0
    clock: float = 0.0

    @property
    def pulse(self) -> float:
        """Beat envelope that jumps to 1.0 on a beat and decays smoothly."""
        return math.exp(-min(10.0, self.beat_age) * 6.0)

    @property
    def energy(self) -> float:
        return max(self.bass, self.mid, self.treble)

    @classmethod
    def silence(cls, bands: int = BANDS, points: int = WAVEFORM_POINTS, clock: float = 0.0) -> "AudioFrame":
        return cls(bands=(0.0,) * bands, waveform=(0.0,) * points, clock=clock)


class SpectrumAnalyzer:
    """FFT spectrum + energy/beat analysis for consecutive audio blocks."""

    def __init__(
        self,
        samplerate: int = 44100,
        blocksize: int = 2048,
        bands: int = BANDS,
        decay: float = 0.86,
        beat_ratio: float = 1.5,
        min_beat_gap: float = 0.17,
        points: int = WAVEFORM_POINTS,
    ) -> None:
        self.samplerate = max(8000, int(samplerate))
        self.blocksize = max(256, int(blocksize))
        self.band_count = max(4, int(bands))
        self.decay = _clamp(float(decay), 0.0, 0.999)
        self.beat_ratio = max(1.05, float(beat_ratio))
        self.min_beat_gap = max(0.05, float(min_beat_gap))
        self.points = max(8, int(points))

        freqs = np.fft.rfftfreq(self.blocksize, 1.0 / self.samplerate)
        top = min(16000.0, freqs[-1] * 0.95)
        edges = np.geomspace(max(30.0, freqs[1]), max(top, 60.0), self.band_count + 1)
        slices = []
        for low, high in zip(edges[:-1], edges[1:]):
            idx = np.nonzero((freqs >= low) & (freqs < high))[0]
            if idx.size == 0:
                idx = np.array([min(len(freqs) - 1, int(np.searchsorted(freqs, (low + high) / 2.0)))])
            slices.append((int(idx[0]), int(idx[-1]) + 1))
        self._slices = slices
        self._window = np.hanning(self.blocksize)
        self._bass_end = max(1, int(np.searchsorted(edges, 250.0)))
        self._mid_end = max(self._bass_end + 1, int(np.searchsorted(edges, 2500.0)))
        self._smooth = np.zeros(self.band_count)
        self._history: deque = deque(maxlen=43)
        self._level = 0.0
        self._clock = 0.0
        self._beat_age = 10.0

    def analyze(self, block, dt: float = 1.0 / 30.0) -> AudioFrame:
        dt = max(1e-4, float(dt))
        self._clock += dt
        self._beat_age = min(10.0, self._beat_age + dt)

        n = self.blocksize
        mono = np.zeros(n, dtype=np.float64) if block is None else _mono(block)
        if mono.size > n:
            mono = mono[-n:]
        elif mono.size < n:
            mono = np.pad(mono, (n - mono.size, 0))

        rms = float(np.sqrt(np.mean(np.square(mono)))) if mono.size else 0.0
        spectrum = np.abs(np.fft.rfft(mono * self._window)) * (2.0 / n)
        band_db = np.array([
            20.0 * math.log10(float(np.max(spectrum[a:b])) + 1e-9)
            for a, b in self._slices
        ])
        norm = np.clip((band_db - _MIN_DB) / (_MAX_DB - _MIN_DB), 0.0, 1.0)
        self._smooth = np.maximum(norm, self._smooth * self.decay)

        instant = min(1.0, rms * 5.0)
        self._level = max(instant, self._level * 0.90)

        beat = False
        strength = 0.0
        if len(self._history) >= 12:
            average = float(np.mean(self._history))
            if instant > max(average * self.beat_ratio, 0.05) and self._beat_age >= self.min_beat_gap:
                beat = True
                strength = min(1.0, instant / max(average, 1e-4) / 3.0)
                self._beat_age = 0.0
        self._history.append(instant)

        bands = tuple(float(v) for v in self._smooth)
        # Peak-per-region, not mean: a narrow hi-hat or sub-bass note should move
        # the visual, and averaging over many quiet bands buried it.
        bass_slice = self._smooth[: self._bass_end]
        mid_slice = self._smooth[self._bass_end: self._mid_end]
        treble_slice = self._smooth[self._mid_end:]
        bass = float(np.max(bass_slice)) if bass_slice.size else 0.0
        mid = float(np.max(mid_slice)) if mid_slice.size else 0.0
        treble = float(np.max(treble_slice)) if treble_slice.size else 0.0

        return AudioFrame(
            rms=rms,
            level=self._level,
            bass=bass,
            mid=mid,
            treble=treble,
            bands=bands,
            waveform=_downsample(mono, self.points),
            beat=beat,
            beat_strength=strength,
            beat_age=self._beat_age,
            clock=self._clock,
        )


class AudioSource:
    """A blocking source of mono/stereo float blocks."""

    samplerate = 44100
    blocksize = 2048
    label = "audio"
    synthetic = False

    def read(self) -> Optional[np.ndarray]:
        raise NotImplementedError

    def close(self) -> None:
        pass


class SystemAudioSource(AudioSource):
    """Captures the default speaker's output (WASAPI loopback on Windows)."""

    synthetic = False

    def __init__(self, samplerate: int = 48000, blocksize: int = 2048) -> None:
        self.samplerate = int(samplerate)
        self.blocksize = int(blocksize)
        self.label = "system output"
        self.error: Optional[str] = None
        self._ctx = None
        self._rec = None

    def open(self) -> bool:
        if self._rec is not None:
            return True
        try:
            import soundcard as sc
        except Exception as exc:  # noqa: BLE001
            self.error = f"SoundCard is unavailable ({exc})"
            return False
        try:
            speaker = sc.default_speaker()
        except Exception as exc:  # noqa: BLE001
            self.error = f"no default speaker ({exc})"
            return False

        attempts = [self.samplerate, 48000, 44100, 96000, 32000]
        for rate in dict.fromkeys(attempts):
            try:
                mic = sc.get_microphone(id=str(speaker.name), include_loopback=True)
                ctx = mic.recorder(samplerate=int(rate), blocksize=self.blocksize)
                rec = ctx.__enter__()
            except Exception as exc:  # noqa: BLE001
                self.error = f"loopback failed for {speaker.name!r}: {exc}"
                continue
            self._ctx, self._rec = ctx, rec
            self.samplerate = int(rate)
            self.label = f"{speaker.name} loopback"
            return True
        return False

    def read(self) -> Optional[np.ndarray]:
        if self._rec is None and not self.open():
            return None
        try:
            data = self._rec.record(numframes=self.blocksize)
        except Exception as exc:  # noqa: BLE001
            self.error = f"capture stopped ({exc})"
            self.close()
            return None
        return np.asarray(data, dtype=np.float64)

    def close(self) -> None:
        ctx, self._ctx, self._rec = self._ctx, None, None
        if ctx is not None:
            try:
                ctx.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass


class SyntheticSource(AudioSource):
    """A generated synth track so the show still runs without loopback."""

    synthetic = True
    label = "demo track"

    def __init__(self, samplerate: int = 44100, blocksize: int = 2048, seed: int = 7) -> None:
        self.samplerate = int(samplerate)
        self.blocksize = int(blocksize)
        self._pos = 0
        self._rng = np.random.default_rng(seed)

    def read(self) -> np.ndarray:
        n = self.blocksize
        t = (self._pos + np.arange(n)) / self.samplerate
        self._pos += n

        beat = 60.0 / 96.0
        bar = (t / (beat * 4.0)).astype(np.int64) % 4
        root = np.array([55.0, 82.41, 65.41, 49.0])[bar]

        kick_phase = (t % beat) / beat
        kick = np.sin(2 * np.pi * (46.0 + 90.0 * np.exp(-kick_phase * 14.0)) * t)
        kick *= np.exp(-kick_phase * 9.0) * 0.9

        snare_phase = ((t + beat) % (beat * 2.0)) / beat
        snare = self._rng.standard_normal(n) * np.exp(-snare_phase * 45.0) * 0.18

        hat_phase = (t % (beat * 0.5)) / (beat * 0.5)
        hat = self._rng.standard_normal(n) * np.exp(-hat_phase * 110.0) * 0.07

        chord = 0.13 * (
            np.sin(2 * np.pi * root * 4.0 * t)
            + 0.8 * np.sin(2 * np.pi * root * 6.3 * t)
            + 0.6 * np.sin(2 * np.pi * root * 7.5 * t)
        )
        shimmer = 0.05 * np.sin(2 * np.pi * (root * 12.0) * t + np.sin(t * 3.0))
        return np.clip(kick + snare + hat + chord + shimmer, -1.0, 1.0)


def open_source(
    samplerate: int = 48000,
    blocksize: int = 2048,
    synthetic: bool = False,
    quiet: bool = False,
) -> AudioSource:
    """Open speaker loopback, falling back to the demo track."""
    if not synthetic:
        source = SystemAudioSource(samplerate=samplerate, blocksize=blocksize)
        if source.open():
            return source
        if not quiet:
            print(f"[audio] {source.error or 'loopback unavailable'}; using the demo track.", flush=True)
            print("[audio] Tip: play Spotify while the visualizer is running.", flush=True)
    return SyntheticSource(blocksize=blocksize)


__all__ = [
    "AudioFrame",
    "AudioSource",
    "BANDS",
    "SpectrumAnalyzer",
    "SyntheticSource",
    "SystemAudioSource",
    "WAVEFORM_POINTS",
    "open_source",
]
