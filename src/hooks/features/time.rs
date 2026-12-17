use crate::game::functions;
use std::ffi::c_void;

pub unsafe extern "system" fn hook_clock_page_ok(p_this: *mut c_void) {
    let completed = unsafe { functions::original_in_level_clock_page_ok_button_clicked(p_this) };
    let config = crate::config::get_config();
    let ready = functions::clock_page_speed_up_ready();

    crate::logger::debug!(
        "clock: ok completed={} enabled={} ready={} page={:p}",
        completed as u8,
        config.enable_clock_page_speed_up as u8,
        ready as u8,
        p_this
    );

    if !completed || !config.enable_clock_page_speed_up || !ready {
        return;
    }

    let suppressed = unsafe { functions::suppress_in_level_clock_page_tick(p_this) };
    let backed = unsafe { functions::back_in_level_clock_page(p_this) };
    crate::logger::debug!(
        "clock: suppressed={} back={} page={:p}",
        suppressed as u8,
        backed as u8,
        p_this
    );
}
