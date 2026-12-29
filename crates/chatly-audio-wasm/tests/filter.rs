use chatly_audio_wasm::{FRAME, Filter};
use std::f32::consts::TAU;

const RATE: f32 = 48_000.0;
const SECOND: usize = 48_000;

/// The same on every run.
fn noise(length: usize, level: f32) -> Vec<f32> {
    let mut state = 88_172_645_463_325_252u64;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            ((state >> 40) as f32 / 8_388_608.0 - 1.0) * level
        })
        .collect()
}

/// A fan: rushing air, and the hum of a motor.
fn fan(length: usize, level: f32) -> Vec<f32> {
    let mut air = 0.0;
    noise(length, 1.0)
        .iter()
        .enumerate()
        .map(|(i, sample)| {
            air = 0.9 * air + 0.3 * sample;
            (0.8 * air + 0.3 * (TAU * 120.0 * i as f32 / RATE).sin()) * level
        })
        .collect()
}

/// Traffic, or a room: mostly low.
fn rumble(length: usize, level: f32) -> Vec<f32> {
    let mut low = 0.0;
    let next = |sample: &f32| {
        low = 0.98 * low + 0.2 * sample;
        low * level
    };
    noise(length, 1.0).iter().map(next).collect()
}

/// Something like a voice: a pitch that moves, with overtones as strong as in an "a", in syllables.
fn voice(length: usize, level: f32) -> Vec<f32> {
    let mut phase = 0.0;
    (0..length)
        .map(|i| {
            let time = i as f32 / RATE;
            let pitch = 130.0 + 25.0 * (TAU * 0.7 * time).sin();
            phase += pitch / RATE;
            let sound: f32 = (1..30)
                .map(|n| {
                    let frequency = pitch * n as f32;
                    let formant = |center: f32, width: f32| 1.0 / (1.0 + ((frequency - center) / width).powi(2));
                    let strength = formant(730.0, 90.0) + 0.5 * formant(1090.0, 110.0) + 0.3 * formant(2440.0, 160.0) + 0.02;
                    strength * (TAU * phase * n as f32).sin()
                })
                .sum();
            sound * level * (TAU * 1.5 * time).sin().max(0.0).sqrt()
        })
        .collect()
}

fn process(filter: &mut Filter, sound: &[f32]) -> Vec<f32> {
    let mut result = Vec::new();
    for frame in sound.chunks_exact(FRAME) {
        filter.samples().copy_from_slice(frame);
        filter.process();
        result.extend_from_slice(filter.samples());
    }
    result
}

/// How loud something is, in dB. The first second is left out: the filter gets used to the noise.
fn loudness(sound: &[f32]) -> f32 {
    let rest = &sound[SECOND..];
    10.0 * (rest.iter().map(|x| x * x).sum::<f32>() / rest.len() as f32 + 1e-12).log10()
}

#[test]
fn removes_noise() {
    // Not flat hiss: how much of that is removed differs a lot from sample to sample
    for (name, sound) in [("fan", fan(5 * SECOND, 0.05)), ("quiet fan", fan(5 * SECOND, 0.005)), ("rumble", rumble(5 * SECOND, 0.05))] {
        let removed = loudness(&sound) - loudness(&process(&mut Filter::new(), &sound));
        println!("{removed} dB of {name} removed");
        assert!(removed > 20.0, "only {removed} dB of {name}");
    }
}

#[test]
fn keeps_a_voice() {
    let sound = voice(5 * SECOND, 0.1);
    let lost = loudness(&sound) - loudness(&process(&mut Filter::new(), &sound));
    println!("{lost} dB of the voice lost");
    assert!(lost.abs() < 3.0, "{lost} dB lost");
}

#[test]
fn makes_a_voice_in_noise_clearer() {
    let clean = voice(5 * SECOND, 0.1);
    let noisy: Vec<f32> = clean.iter().zip(fan(clean.len(), 0.03)).map(|(a, b)| a + b).collect();
    let result = process(&mut Filter::new(), &noisy);
    // The result comes one frame later
    let error = |sound: &[f32], delay: usize| -> f32 {
        let differences: Vec<f32> = sound[delay..].iter().zip(&clean).map(|(a, b)| a - b).collect();
        loudness(&differences)
    };
    let (before, after) = (error(&noisy, 0), error(&result, FRAME));
    println!("difference to the clean voice: {before} dB before, {after} dB after");
    assert!(after < before - 3.0, "{before} dB before, {after} dB after");
}

#[test]
fn silence_stays_silent() {
    assert!(process(&mut Filter::new(), &vec![0.0; SECOND]).iter().all(|&sample| sample.abs() < 1e-6));
}

#[test]
fn broken_samples_do_no_lasting_harm() {
    let mut filter = Filter::new();
    let mut broken = noise(FRAME * 4, 0.1);
    (broken[5], broken[600], broken[1000], broken[1001]) = (f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1e30);
    for sample in process(&mut filter, &broken) {
        assert!(sample.is_finite() && sample.abs() <= 1.0);
    }
    let sound = voice(5 * SECOND, 0.1);
    let lost = loudness(&sound) - loudness(&process(&mut filter, &sound));
    assert!(lost.abs() < 3.0, "{lost} dB lost");
}

#[test]
fn two_filters_do_not_influence_each_other() {
    let (sound, other) = (voice(SECOND, 0.1), noise(SECOND, 0.5));
    let alone = process(&mut Filter::new(), &sound);
    let (mut first, mut second) = (Filter::new(), Filter::new());
    let mut result = Vec::new();
    for (a, b) in sound.chunks_exact(FRAME).zip(other.chunks_exact(FRAME)) {
        process(&mut second, b);
        result.extend(process(&mut first, a));
    }
    assert_eq!(alone, result);
}

#[test]
fn the_interface_for_webassembly_does_the_same() {
    let sound = voice(SECOND / 10, 0.1);
    let expected = process(&mut Filter::new(), &sound);
    let filter = chatly_audio_wasm::filter_new();
    let mut result = Vec::new();
    for frame in sound.chunks_exact(FRAME) {
        // Safe: the filter is alive until the end, and nothing else uses its samples
        unsafe {
            let samples = std::slice::from_raw_parts_mut(chatly_audio_wasm::filter_samples(filter), FRAME);
            samples.copy_from_slice(frame);
            let voice = chatly_audio_wasm::filter_process(filter);
            assert!((0.0..=1.0).contains(&voice));
            result.extend_from_slice(samples);
        }
    }
    unsafe { chatly_audio_wasm::filter_free(filter) };
    assert_eq!(expected, result);
}
