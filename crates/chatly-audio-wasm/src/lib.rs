//! Removes noise from the sound of a microphone.
//!
//! The interface is plain memory and numbers, without wasm-bindgen: an audio worklet has no
//! `TextDecoder`, which its code needs. See `src/calls/effects/noiseFilter.ts` for the other side.

use nnnoiseless::DenoiseState;

/// Samples that are processed at once: 10 ms at 48 kHz, the only rate that the model knows.
pub const FRAME: usize = DenoiseState::FRAME_SIZE;

/// The model expects samples as 16-bit numbers, and Web Audio gives them from -1 to 1.
const SCALE: f32 = 32768.0;

/// One microphone. The filter remembers what it heard before.
pub struct Filter {
    state: Box<DenoiseState<'static>>,
    samples: [f32; FRAME],
}

impl Filter {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self { state: DenoiseState::new(), samples: [0.0; FRAME] }
    }

    /// The samples to process, which `process` replaces with the result.
    pub fn samples(&mut self) -> &mut [f32; FRAME] {
        &mut self.samples
    }

    /// Returns how likely it is that someone speaks, from 0 to 1.
    pub fn process(&mut self) -> f32 {
        let mut input = [0.0; FRAME];
        for (scaled, sample) in input.iter_mut().zip(self.samples) {
            // One broken sample would otherwise stay in the filter, and silence it for good
            *scaled = if sample.is_finite() { sample.clamp(-1.0, 1.0) * SCALE } else { 0.0 };
        }
        let voice = self.state.process_frame(&mut self.samples, &input);
        for sample in &mut self.samples {
            *sample = (*sample / SCALE).clamp(-1.0, 1.0);
        }
        voice
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn filter_new() -> *mut Filter {
    Box::into_raw(Box::new(Filter::new()))
}

/// Where the samples are, as `FRAME` numbers of 32 bits.
///
/// # Safety
/// `filter` must come from `filter_new`, and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn filter_samples(filter: *mut Filter) -> *mut f32 {
    unsafe { (*filter).samples.as_mut_ptr() }
}

/// # Safety
/// `filter` must come from `filter_new`, and not have been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn filter_process(filter: *mut Filter) -> f32 {
    unsafe { (*filter).process() }
}

/// # Safety
/// `filter` must come from `filter_new`, and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn filter_free(filter: *mut Filter) {
    drop(unsafe { Box::from_raw(filter) });
}
