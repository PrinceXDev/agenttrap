"""Synthesize the original 3-minute soundtrack for the AgentTrap launch video.

Every cue time below is derived from the scene frame numbers in src/ (30 fps),
so if a scene is retimed, update the matching constant here.

Usage: python scripts/make_soundtrack.py public/soundtrack.wav
"""
import sys
import wave

import numpy as np

SR = 44100
DUR = 180.0
N = int(SR * DUR)
rng = np.random.default_rng(7)

L = np.zeros(N)
R = np.zeros(N)
SEND_L = np.zeros(N)  # reverb send
SEND_R = np.zeros(N)


def t_axis(n):
    return np.arange(n) / SR


def place(sig, at, gain=1.0, pan=0.0, send=0.0):
    """Mix a mono signal in at `at` seconds. pan -1..1, send = reverb amount."""
    i = int(at * SR)
    if i >= N:
        return
    sig = sig[: N - i] * gain
    lg = np.cos((pan + 1) * np.pi / 4)
    rg = np.sin((pan + 1) * np.pi / 4)
    L[i : i + len(sig)] += sig * lg
    R[i : i + len(sig)] += sig * rg
    if send:
        SEND_L[i : i + len(sig)] += sig * lg * send
        SEND_R[i : i + len(sig)] += sig * rg * send


def lowpass(x, k):
    """Cheap FIR lowpass: Hann-window moving average of length k."""
    if k <= 1:
        return x
    w = np.hanning(k)
    return np.convolve(x, w / w.sum(), mode="same")


def sweep(f0, f1, dur, curve=3.0):
    t = t_axis(int(dur * SR))
    f = f1 + (f0 - f1) * np.exp(-curve * t / dur)
    return np.sin(2 * np.pi * np.cumsum(f) / SR)


# ---------- instruments ----------

def thump(gain=1.0):
    d = 0.32
    t = t_axis(int(d * SR))
    body = sweep(70, 38, d, 5) * np.exp(-t * 14)
    click = lowpass(rng.standard_normal(len(t)), 30) * np.exp(-t * 90) * 0.5
    return (body + click) * gain


def heartbeat(at, gain):
    place(thump(1.0), at, gain, 0, 0.1)
    place(thump(0.7), at + 0.27, gain, 0, 0.1)


def impact(gain=1.0, length=3.5, bright=False):
    t = t_axis(int(length * SR))
    sub = sweep(110, 32, length, 4) * np.exp(-t * 1.6)
    noise = lowpass(rng.standard_normal(len(t)), 18) * np.exp(-t * 9) * 0.9
    sig = sub + noise
    if bright:
        for f, a in ((587.33, 0.10), (880.0, 0.08), (1174.66, 0.05), (1760.0, 0.03)):
            sig += np.sin(2 * np.pi * f * t) * np.exp(-t * 0.9) * a
    return np.tanh(sig * 1.4) * gain * 1.6


def pluck(freq, dur=0.55):
    t = t_axis(int(dur * SR))
    env = np.minimum(t / 0.004, 1) * np.exp(-t * 7.5)
    s = np.sin(2 * np.pi * freq * t) + 0.32 * np.sin(4 * np.pi * freq * t) + 0.1 * np.sin(6 * np.pi * freq * t)
    return s * env


def tick():
    t = t_axis(int(0.03 * SR))
    n = np.diff(rng.standard_normal(len(t) + 1))
    return n * np.exp(-t * 220)


def key_click():
    t = t_axis(int(0.025 * SR))
    n = np.diff(lowpass(rng.standard_normal(len(t) + 1), 3))
    return n * np.exp(-t * 300)


def drone(freqs, start, end, fade_in, fade_out, gain, lfo=0.07):
    n = int((end - start) * SR)
    t = t_axis(n)
    sig = np.zeros(n)
    for k, f in enumerate(freqs):
        ph = rng.uniform(0, 2 * np.pi)
        trem = 0.75 + 0.25 * np.sin(2 * np.pi * (lfo + k * 0.013) * t + k)
        sig += np.sin(2 * np.pi * f * t + ph) * trem / len(freqs)
    env = np.minimum(1, t / fade_in) * np.minimum(1, (t[-1] - t) / fade_out)
    return np.tanh(sig * 1.6) * env * gain


def note(name):
    names = {"C": -9, "C#": -8, "D": -7, "D#": -6, "E": -5, "F": -4, "F#": -3, "G": -2, "G#": -1, "A": 0, "A#": 1, "B": 2}
    pitch, octave = name[:-1], int(name[-1])
    return 440.0 * 2 ** ((names[pitch] + 12 * (octave - 4)) / 12)


# ---------- score ----------
F = lambda frames: frames / 30.0  # noqa: E731  frame -> seconds

# Scene starts (seconds), matching SCENES in src/theme.ts.
S = {"threat": 0, "problem": 18, "attack": 36, "meet": 54, "how": 72, "demo": 96, "defense": 126, "trust": 150, "final": 168}

# Scene 1: heartbeat synced to the ECG spikes (one every 30 frames, first at frame 15).
for k, at in enumerate(np.arange(0.5, 11.0, 1.0)):
    heartbeat(at, 0.75 if k < 3 else 0.5)
# Threat drone: A minor with a Bb rub, swelling through the attack, cut dead at the freeze.
place(drone([55, 55.4, 82.41, 110, 116.54], 2.0, 54.2, 6.0, 0.15, 0.3), 2.0)
rumble = lowpass(rng.standard_normal(int(52 * SR)), 900)
rumble *= np.minimum(1, t_axis(len(rumble)) / 10) / (np.std(rumble) + 1e-9)
place(rumble, 2.0, 0.05)
place(impact(0.55), S["threat"] + F(350), 0, 0.25)
place(impact(0.95), S["threat"] + F(425), 0, 0.35)

# Scene 3: faster, anxious heartbeat; trap snap; title hits.
for at in np.arange(S["attack"] + 0.5, S["attack"] + 11.5, 0.62):
    heartbeat(at, 0.4)
place(impact(0.9, 2.5), S["attack"] + F(200), 0, 0.3)
place(impact(0.85), S["attack"] + F(365), 0, 0.35)
place(impact(1.0), S["attack"] + F(410), 0, 0.45)

# Scene 4: riser into the freeze, cyan sweep panned with the wave, bright logo hit.
rise_len = 4.6
t = t_axis(int(rise_len * SR))
riser = (np.sin(2 * np.pi * np.cumsum(180 * (1400 / 180) ** (t / rise_len)) / SR) * 0.25 + lowpass(rng.standard_normal(len(t)), 6) * 0.5) * (t / rise_len) ** 2.5
place(riser, S["meet"] + F(40) - rise_len, 0.5, 0, 0.3)
sw_len = F(125)
t = t_axis(int(sw_len * SR))
whoosh = lowpass(rng.standard_normal(len(t)), 10) * np.sin(np.pi * t / sw_len) ** 2
for chunk in range(10):
    a, b = int(len(t) * chunk / 10), int(len(t) * (chunk + 1) / 10)
    place(whoosh[a:b], S["meet"] + F(40) + a / SR, 0.35, -0.9 + 1.8 * chunk / 9, 0.3)
place(impact(1.25, 6.0, bright=True), S["meet"] + F(200), 0, 0.6)
place(impact(0.6, 4.0, bright=True), S["meet"] + F(340), 0, 0.5)

# Defense pad in D: enters with the logo, carries to the end.
place(drone([73.42, 110, 146.83, 185.0, 220.0], S["meet"] + 6.5, 179.5, 5.0, 9.0, 0.42, 0.05), S["meet"] + 6.5)

# Pulse: 8th-note arpeggio at 110 bpm through scenes 5-8, with a gap for SCAN. DETECT. PROTECT.
BEAT = 60 / 110
CHORDS = [
    ["D4", "F#4", "A4", "E5"],
    ["B3", "D4", "F#4", "A4"],
    ["G3", "B3", "D4", "F#4"],
    ["A3", "C#4", "E4", "A4"],
]
PATTERN = [0, 1, 2, 3, 2, 1, 2, 3]
arp_start = S["how"] + 0.4
drop_a, drop_b = S["defense"] + F(570), S["defense"] + F(660)
at = arp_start
step = 0
while at < S["final"] - 0.6:
    chord = CHORDS[(step // 16) % 4]
    f = note(chord[PATTERN[step % 8]])
    if not (drop_a <= at < drop_b):
        build = min(1.0, (at - arp_start) / 12)
        level = 0.16 * build * (0.55 if at > S["trust"] else 1.0)
        place(pluck(f), at, level, -0.45 if step % 2 else 0.45, 0.45)
        if step % 2 == 0 and S["demo"] <= at < S["trust"]:
            place(thump(0.5), at, 0.35, 0, 0.0)
        if step % 2 == 1 and S["demo"] + 4 <= at < S["trust"]:
            place(tick(), at, 0.05, 0.3 if step % 4 == 1 else -0.3, 0.1)
    at += BEAT / 2
    step += 1

# Scene 6: keystrokes while the command is typed (frames 22-92, 46 characters).
for k in range(46):
    place(key_click(), S["demo"] + F(22) + k * F(70) / 46 + rng.uniform(-0.01, 0.01), 0.09, rng.uniform(-0.2, 0.2))
place(impact(0.8, 3.0), S["demo"] + F(660), 0, 0.35)  # "NO - REVIEW REQUIRED."

# Scene 7: three hits for SCAN. DETECT. PROTECT.
for k, fr in enumerate((575, 600, 625)):
    place(impact(0.75 + 0.1 * k, 3.0, bright=k == 2), S["defense"] + fr / 30, 0, 0.4)

# Scene 9: the brand hit, with a long shimmering D major tail.
place(impact(1.15, 9.0, bright=True), S["final"] + F(10), 0, 0.7)
tail = drone([146.83, 220.0, 293.66, 369.99, 440.0, 587.33], 0, 11.0, 0.05, 6.0, 0.35, 0.11)
place(tail, S["final"] + F(10), 1.0, 0, 0.6)

# ---------- reverb + master ----------
def reverb(x, seconds=2.6, seed=0):
    r = np.random.default_rng(seed)
    n = int(seconds * SR)
    ir = r.standard_normal(n) * np.exp(-np.arange(n) / SR * 2.8)
    ir = lowpass(ir, 6)
    ir /= np.sqrt(np.sum(ir**2))
    size = 1 << int(np.ceil(np.log2(len(x) + n)))
    y = np.fft.irfft(np.fft.rfft(x, size) * np.fft.rfft(ir, size), size)
    return y[: len(x)]


L += reverb(SEND_L, seed=1) * 0.9
R += reverb(SEND_R, seed=2) * 0.9

mix = np.stack([L, R], axis=1)
mix -= mix.mean(axis=0)
mix = np.tanh(mix / (np.max(np.abs(mix)) + 1e-9) * 1.3)
mix /= np.max(np.abs(mix))
mix *= 0.89
fade = np.ones(N)
fade[: int(0.05 * SR)] = np.linspace(0, 1, int(0.05 * SR))
fade[-int(1.5 * SR) :] = np.linspace(1, 0, int(1.5 * SR))
mix *= fade[:, None]

out = sys.argv[1] if len(sys.argv) > 1 else "public/soundtrack.wav"
with wave.open(out, "wb") as w:
    w.setnchannels(2)
    w.setsampwidth(2)
    w.setframerate(SR)
    w.writeframes((mix * 32767).astype("<i2").tobytes())
print(f"wrote {out}: {DUR:.0f}s stereo {SR} Hz")
