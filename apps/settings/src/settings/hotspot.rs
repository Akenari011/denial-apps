//! The Hotspot page: the switch and live status, then SSID, security,
//! password, band, Wi-Fi standard, country and hidden flag. What the user does
//! goes to `crate::hotspot::Link`, which drives NetworkManager or the hostapd
//! helper; state and client count come back from `crate::hotspot::follow`.

use std::future::Future;
use std::rc::Rc;

use denial_look::words::{fill, tr};
use denial_look_gpui::{Icon, icon, island, say, solid};
use gpui::{
    AsyncApp, Context, Div, Focusable, SharedString, WeakEntity, Window, div, prelude::*, px,
};

use super::parts::ROW_PAD;
use super::{Dialog, Layer, Screen, Settings};
use crate::country;
use crate::hotspot::{self, Band, Phase, Security, Standard};

/// Hotspot as Settings knows it.
#[derive(Default)]
pub(super) struct HotspotPage {
    pub state: hotspot::State,
    pub link: Option<hotspot::Link>,
    pub read: bool,
    /// Why the last action failed, shown as a banner until the next action.
    pub error: Option<SharedString>,
    /// Whether the password row shows the password in plain text.
    pub reveal_password: bool,
    /// A setting change is on its way to NetworkManager (or restarting).
    pub busy: bool,
}

enum ConfigRow {
    Ssid,
    Security,
    Password,
    Band,
    Standard,
    Country,
    Hidden,
}

impl Settings {
    /// Follows the hotspot for as long as the window lives.
    pub(super) async fn follow_hotspot(this: WeakEntity<Self>, cx: &mut AsyncApp) {
        let (updates, received) = async_channel::unbounded();
        let _follow = cx.background_spawn(hotspot::follow(updates));
        while let Ok(update) = received.recv().await {
            let taken = this.update(cx, |view, cx| {
                let mut changed = false;
                match update {
                    hotspot::Update::Link(link) => {
                        if view.hotspot.link.is_some() != link.is_some() {
                            view.hotspot.link = link;
                            changed = true;
                        }
                    }
                    hotspot::Update::State(state) => {
                        if view.hotspot.state != state || !view.hotspot.read {
                            view.hotspot.state = state;
                            view.hotspot.read = true;
                            changed = true;
                        }
                    }
                }
                if changed {
                    cx.notify();
                }
            });
            if taken.is_err() {
                return;
            }
        }
    }

    pub(super) fn hotspot_page(&self, layer: Layer, cx: &mut Context<Self>) -> Vec<Div> {
        let hotspot = &self.hotspot;
        if !hotspot.read {
            return Vec::new();
        }
        if hotspot.link.is_none() {
            return vec![self.missing(
                Icon::Hotspot,
                "Hotspot is not available",
                "NetworkManager does not run on this phone",
            )];
        }
        let state = &hotspot.state;
        if !state.has_device {
            return vec![self.missing(
                Icon::Hotspot,
                "No Wi-Fi hardware",
                "A hotspot shares over Wi-Fi, and NetworkManager finds no Wi-Fi device",
            )];
        }

        let live = layer.live();
        let on = matches!(state.phase, Phase::Starting | Phase::On);
        let detail: SharedString = match state.phase {
            Phase::Off => tr("Off").into(),
            Phase::Starting => tr("Turning on…").into(),
            Phase::Stopping => tr("Turning off…").into(),
            Phase::On => fill(
                "On · {count} devices connected",
                &[("count", &state.clients.to_string())],
            )
            .into(),
        };
        let switch = self.row(
            "hotspot-on",
            Some(Icon::Hotspot),
            "Use Hotspot",
            Some(detail),
            (true, true),
        );
        let switch = self.live(
            switch.child(self.toggle(on)),
            live,
            cx,
            move |this, _, cx| this.set_hotspot_enabled(!on, cx),
        );
        let mut parts = vec![island(&self.look).child(switch)];

        if let Some(error) = hotspot.error.clone() {
            parts.push(
                island(&self.look).child(
                    self.row(
                        "hotspot-error",
                        Some(Icon::Alert),
                        error,
                        None,
                        (true, true),
                    )
                    .text_color(solid(self.look.palette.error)),
                ),
            );
        }

        if !state.dnsmasq && hotspot.error.is_none() {
            parts.push(
                island(&self.look).child(
                    self.row(
                        "hotspot-dnsmasq",
                        Some(Icon::Alert),
                        "Install dnsmasq to share this connection",
                        None,
                        (true, true),
                    )
                    .text_color(solid(self.look.palette.error)),
                ),
            );
        }

        if state.config.band == Band::A6 && self.country == Some("CN") {
            parts.push(
                island(&self.look).child(
                    self.row(
                        "hotspot-region-warning",
                        Some(Icon::Alert),
                        "6 GHz requires a region that allows it (e.g. JP / US)",
                        None,
                        (true, true),
                    )
                    .text_color(solid(self.look.palette.error)),
                ),
            );
        }

        let config = &state.config;
        let has_country = country::available();
        let mut rows = vec![ConfigRow::Ssid, ConfigRow::Security];
        if config.security != Security::Open {
            rows.push(ConfigRow::Password);
        }
        rows.push(ConfigRow::Band);
        rows.push(ConfigRow::Standard);
        if has_country {
            rows.push(ConfigRow::Country);
        }
        rows.push(ConfigRow::Hidden);

        let editable = live && !hotspot.busy;
        let band = config.band;
        let standard = config.standard;
        let security = config.security;
        let hidden = config.hidden;
        let password = if hotspot.reveal_password {
            config.password.clone()
        } else {
            "•".repeat(config.password.chars().count().min(24))
        };

        parts.push(self.chip_row("Hotspot settings"));
        parts.push(
            self.rows_island(rows.into_iter(), ROW_PAD, move |row, ends| match row {
                ConfigRow::Ssid => {
                    let ssid = self.hotspot.state.config.ssid.clone();
                    let row = self
                        .row("hotspot-ssid", None, "Hotspot name", None, ends)
                        .child(self.value(ssid))
                        .child(self.chevron());
                    self.live(row, editable, cx, move |this, window, cx| {
                        this.ask_hotspot_ssid(window, cx);
                    })
                }
                ConfigRow::Security => {
                    let picked = security.index();
                    let detail: Option<SharedString> =
                        (band == Band::A6).then(|| tr("6 GHz requires WPA3").into());
                    let security_live = editable && band != Band::A6;
                    self.options_row(
                        "hotspot-security",
                        "Security",
                        detail,
                        &Security::LABELS,
                        picked,
                        security_live,
                        ends,
                        cx,
                        Rc::new(|this, option, _, cx| {
                            this.set_hotspot_security(Security::from_index(option), cx)
                        }),
                    )
                }
                ConfigRow::Password => {
                    let eye_glyph = if hotspot.reveal_password {
                        Icon::EyeOff
                    } else {
                        Icon::Eye
                    };
                    let eye = div()
                        .id("hotspot-reveal")
                        .flex_none()
                        .w(px(32.))
                        .h(px(36.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded_full()
                        .child(icon(eye_glyph, px(19.), solid(self.look.palette.secondary)));
                    let eye = self.pressable(eye, cx, |this, _, cx| {
                        this.hotspot.reveal_password = !this.hotspot.reveal_password;
                        cx.notify();
                    });
                    let row = self
                        .row("hotspot-password", None, "Password", None, ends)
                        .child(self.value(password.clone()))
                        .child(eye)
                        .child(self.chevron());
                    self.live(row, editable, cx, move |this, window, cx| {
                        this.ask_hotspot_password(window, cx);
                    })
                }
                ConfigRow::Band => self.options_row(
                    "hotspot-band",
                    "Band",
                    None,
                    &Band::LABELS,
                    band.index(),
                    editable,
                    ends,
                    cx,
                    Rc::new(|this, option, _, cx| {
                        this.set_hotspot_band(Band::from_index(option), cx)
                    }),
                ),
                ConfigRow::Standard => self.options_row(
                    "hotspot-standard",
                    "Wi-Fi standard",
                    None,
                    &Standard::LABELS,
                    standard.index(),
                    editable,
                    ends,
                    cx,
                    Rc::new(|this, option, _, cx| {
                        this.set_hotspot_standard(Standard::from_index(option), cx)
                    }),
                ),
                ConfigRow::Country => {
                    let shown: SharedString = match self.country {
                        Some(code) => {
                            let name = country::name(code);
                            if name.is_empty() {
                                code.into()
                            } else {
                                format!("{name} ({code})").into()
                            }
                        }
                        None => tr("Not set").into(),
                    };
                    let row = self
                        .row("hotspot-country", None, "Country or region", None, ends)
                        .child(self.value(shown))
                        .child(self.chevron());
                    self.live(row, editable, cx, move |this, window, cx| {
                        this.open_hotspot_country(window, cx);
                    })
                }
                ConfigRow::Hidden => {
                    let row = self.row(
                        "hotspot-hidden",
                        None,
                        "Hidden network",
                        Some(tr("Stops broadcasting the hotspot name").into()),
                        ends,
                    );
                    self.live(
                        row.child(self.toggle(hidden)),
                        editable,
                        cx,
                        move |this, _, cx| this.set_hotspot_hidden(!hidden, cx),
                    )
                }
            }),
        );

        parts
    }

    pub(super) fn hotspot_summary(&self) -> Option<SharedString> {
        if !self.hotspot.read || self.hotspot.link.is_none() {
            return None;
        }
        Some(match self.hotspot.state.phase {
            Phase::Off => tr("Off").into(),
            Phase::Starting => tr("Turning on…").into(),
            Phase::Stopping => tr("Turning off…").into(),
            Phase::On => {
                let ssid = &self.hotspot.state.config.ssid;
                if ssid.is_empty() {
                    tr("On").into()
                } else {
                    ssid.clone().into()
                }
            }
        })
    }

    fn set_hotspot_enabled(&mut self, on: bool, cx: &mut Context<Self>) {
        let Some(link) = self.hotspot.link.clone() else {
            return;
        };
        self.hotspot.error = None;
        self.hotspot.busy = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = link.set_enabled(on).await;
            let _ = this.update(cx, |view, cx| {
                view.hotspot.busy = false;
                if let Err(why) = result {
                    view.hotspot.error = Some(say(why).into());
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn change_hotspot_config<F, Fut>(
        &mut self,
        local: impl FnOnce(&mut hotspot::Config),
        action: F,
        cx: &mut Context<Self>,
    ) where
        F: FnOnce(hotspot::Link) -> Fut + 'static,
        Fut: Future<Output = Result<hotspot::Config, String>> + 'static,
    {
        let Some(link) = self.hotspot.link.clone() else {
            return;
        };
        let before = self.hotspot.state.config.clone();
        local(&mut self.hotspot.state.config);
        self.hotspot.error = None;
        self.hotspot.busy = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = action(link).await;
            let _ = this.update(cx, |view, cx| {
                view.hotspot.busy = false;
                match result {
                    Ok(config) => {
                        view.hotspot.state.config = config;
                        view.hotspot.error = None;
                    }
                    Err(why) => {
                        view.hotspot.state.config = before;
                        view.hotspot.error = Some(say(why).into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn set_hotspot_band(&mut self, band: Band, cx: &mut Context<Self>) {
        if self.hotspot.busy || band == self.hotspot.state.config.band {
            return;
        }
        self.change_hotspot_config(
            move |config| {
                config.band = band;
                if !config.security.allowed_on(band) {
                    config.security = Security::Wpa3;
                }
            },
            move |link| async move { link.set_band(band).await },
            cx,
        );
    }

    fn set_hotspot_standard(&mut self, standard: Standard, cx: &mut Context<Self>) {
        if self.hotspot.busy || standard == self.hotspot.state.config.standard {
            return;
        }
        self.change_hotspot_config(
            move |config| config.standard = standard,
            move |link| async move { link.set_standard(standard).await },
            cx,
        );
    }

    fn open_hotspot_country(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.countries_from_hotspot = true;
        self.country_field.update(cx, |input, cx| input.clear(cx));
        self.open(Screen::Countries, window, cx);
    }

    fn set_hotspot_security(&mut self, security: Security, cx: &mut Context<Self>) {
        if self.hotspot.busy
            || security == self.hotspot.state.config.security
            || !security.allowed_on(self.hotspot.state.config.band)
        {
            return;
        }
        self.change_hotspot_config(
            move |config| {
                config.security = security;
                if security != Security::Open && config.password.len() < 8 {
                    config.password = hotspot::random_password();
                }
            },
            move |link| async move { link.set_security(security).await },
            cx,
        );
    }

    fn set_hotspot_hidden(&mut self, hidden: bool, cx: &mut Context<Self>) {
        self.change_hotspot_config(
            move |config| config.hidden = hidden,
            move |link| async move { link.set_hidden(hidden).await },
            cx,
        );
    }

    fn ask_hotspot_ssid(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.hotspot.state.config.ssid.clone();
        self.output_field
            .update(cx, |field, cx| field.set_text(current, cx));
        self.show(
            Dialog::TextEdit {
                title: "Hotspot name".into(),
                detail: "Up to 32 characters",
                valid: Rc::new(|text| hotspot::valid_ssid(text)),
                save: Rc::new(|this, ssid, cx| this.save_hotspot_ssid(ssid, cx)),
            },
            cx,
        );
        window.focus(&self.output_field.focus_handle(cx), cx);
    }

    fn save_hotspot_ssid(&mut self, ssid: String, cx: &mut Context<Self>) {
        let ssid = ssid.trim().to_owned();
        if !hotspot::valid_ssid(&ssid) || ssid == self.hotspot.state.config.ssid {
            return;
        }
        let local = ssid.clone();
        self.change_hotspot_config(
            move |config| config.ssid = local,
            move |link| async move { link.set_ssid(ssid).await },
            cx,
        );
    }

    fn ask_hotspot_password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.clear_secrets(cx);
        let current = self.hotspot.state.config.password.clone();
        self.password
            .update(cx, |field, cx| field.set_text(current, cx));
        self.show(Dialog::HotspotPassword, cx);
        window.focus(&self.password.focus_handle(cx), cx);
    }

    pub(super) fn save_hotspot_password(&mut self, password: String, cx: &mut Context<Self>) {
        if !hotspot::valid_password(&password) || password == self.hotspot.state.config.password {
            return;
        }
        let local = password.clone();
        self.change_hotspot_config(
            move |config| config.password = local,
            move |link| async move { link.set_password(password).await },
            cx,
        );
    }
}
