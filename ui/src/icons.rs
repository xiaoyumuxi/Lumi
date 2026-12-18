use nsh_core::element::ImageSrc;
use nsh_core::element::IntoReactive;
use nsh_core::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Icon {
    Dashboard,
    Layers,
    Link,
    Tailscale,
    Route,
    Globe,
    Logs,
    Activity,
    Sliders,
    More,
    Sidebar,
    Refresh,
    Play,
    Stop,
    X,
    Check,
    Search,
    ChevronRight,
    ChevronDown,
    Cpu,
    Gauge,
    Clock,
    Exit,
    Terminal,
    Copy,
    Zap,
    Sun,
    Moon,
    Plus,
    Shield,
    Edit,
    Trash,
    Key,
    Download,
}

fn body(name: Icon) -> &'static str {
    match name {
        Icon::Dashboard => {
            "<rect width=\"7\" height=\"9\" x=\"3\" y=\"3\" rx=\"1.5\"/><rect width=\"7\" height=\"5\" x=\"14\" y=\"3\" rx=\"1.5\"/><rect width=\"7\" height=\"9\" x=\"14\" y=\"12\" rx=\"1.5\"/><rect width=\"7\" height=\"5\" x=\"3\" y=\"16\" rx=\"1.5\"/>"
        }
        Icon::Layers => {
            "<path d=\"m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z\"/><path d=\"m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65\"/><path d=\"m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65\"/>"
        }
        Icon::Link => {
            "<path d=\"M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71\"/><path d=\"M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71\"/>"
        }
        Icon::Tailscale => {
            "<g stroke=\"none\" fill=\"currentColor\"><circle cx=\"4\" cy=\"4\" r=\"2.6\" opacity=\".35\"/><circle cx=\"12\" cy=\"4\" r=\"2.6\" opacity=\".35\"/><circle cx=\"20\" cy=\"4\" r=\"2.6\" opacity=\".35\"/><circle cx=\"4\" cy=\"12\" r=\"2.6\"/><circle cx=\"12\" cy=\"12\" r=\"2.6\"/><circle cx=\"20\" cy=\"12\" r=\"2.6\"/><circle cx=\"4\" cy=\"20\" r=\"2.6\" opacity=\".35\"/><circle cx=\"12\" cy=\"20\" r=\"2.6\"/><circle cx=\"20\" cy=\"20\" r=\"2.6\" opacity=\".35\"/></g>"
        }
        Icon::Route => {
            "<circle cx=\"6\" cy=\"19\" r=\"3\"/><path d=\"M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15\"/><circle cx=\"18\" cy=\"5\" r=\"3\"/>"
        }
        Icon::Globe => {
            "<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20\"/><path d=\"M2 12h20\"/>"
        }
        Icon::Logs => {
            "<path d=\"M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z\"/><path d=\"M14 2v4a2 2 0 0 0 2 2h4\"/><path d=\"M10 9H8\"/><path d=\"M16 13H8\"/><path d=\"M16 17H8\"/>"
        }
        Icon::Activity => {
            "<path d=\"M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2\"/>"
        }
        Icon::Sliders => {
            "<path d=\"M21 4h-7\"/><path d=\"M10 4H3\"/><path d=\"M21 12h-9\"/><path d=\"M8 12H3\"/><path d=\"M21 20h-5\"/><path d=\"M12 20H3\"/><path d=\"M14 2v4\"/><path d=\"M8 10v4\"/><path d=\"M16 18v4\"/>"
        }
        Icon::More => {
            "<circle cx=\"12\" cy=\"12\" r=\"1\"/><circle cx=\"19\" cy=\"12\" r=\"1\"/><circle cx=\"5\" cy=\"12\" r=\"1\"/>"
        }
        Icon::Sidebar => {
            "<rect width=\"18\" height=\"18\" x=\"3\" y=\"3\" rx=\"2\"/><path d=\"M9 3v18\"/>"
        }
        Icon::Refresh => {
            "<path d=\"M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8\"/><path d=\"M21 3v5h-5\"/><path d=\"M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16\"/><path d=\"M8 16H3v5\"/>"
        }
        Icon::Play => {
            "<path d=\"M6 4.5v15a1 1 0 0 0 1.5.86l12.5-7.5a1 1 0 0 0 0-1.72L7.5 3.64A1 1 0 0 0 6 4.5Z\"/>"
        }
        Icon::Stop => {
            "<g stroke=\"none\" fill=\"currentColor\"><rect x=\"5.5\" y=\"5.5\" width=\"13\" height=\"13\" rx=\"2.5\"/></g>"
        }
        Icon::X => "<path d=\"M18 6 6 18\"/><path d=\"m6 6 12 12\"/>",
        Icon::Check => "<path d=\"M20 6 9 17l-5-5\"/>",
        Icon::Search => "<circle cx=\"11\" cy=\"11\" r=\"7.5\"/><path d=\"m21 21-4.3-4.3\"/>",
        Icon::ChevronRight => "<path d=\"m9 18 6-6-6-6\"/>",
        Icon::ChevronDown => "<path d=\"m6 9 6 6 6-6\"/>",
        Icon::Cpu => {
            "<rect width=\"16\" height=\"16\" x=\"4\" y=\"4\" rx=\"2\"/><rect width=\"6\" height=\"6\" x=\"9\" y=\"9\" rx=\"1\"/><path d=\"M15 2v2\"/><path d=\"M15 20v2\"/><path d=\"M2 15h2\"/><path d=\"M2 9h2\"/><path d=\"M20 15h2\"/><path d=\"M20 9h2\"/><path d=\"M9 2v2\"/><path d=\"M9 20v2\"/>"
        }
        Icon::Gauge => "<path d=\"m12 14 4-4\"/><path d=\"M3.34 19a10 10 0 1 1 17.32 0\"/>",
        Icon::Clock => "<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 6v6l4 2\"/>",
        Icon::Exit => "<path d=\"M7 7h10v10\"/><path d=\"M7 17 17 7\"/>",
        Icon::Terminal => "<path d=\"m4 17 6-6-6-6\"/><path d=\"M12 19h8\"/>",
        Icon::Copy => {
            "<rect width=\"13\" height=\"13\" x=\"9\" y=\"9\" rx=\"2\"/><path d=\"M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1\"/>"
        }
        Icon::Zap => {
            "<path d=\"M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z\"/>"
        }
        Icon::Sun => {
            "<circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 2v2\"/><path d=\"M12 20v2\"/><path d=\"m4.93 4.93 1.41 1.41\"/><path d=\"m17.66 17.66 1.41 1.41\"/><path d=\"M2 12h2\"/><path d=\"M20 12h2\"/><path d=\"m6.34 17.66-1.41 1.41\"/><path d=\"m19.07 4.93-1.41 1.41\"/>"
        }
        Icon::Moon => "<path d=\"M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z\"/>",
        Icon::Plus => "<path d=\"M5 12h14\"/><path d=\"M12 5v14\"/>",
        Icon::Shield => {
            "<path d=\"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z\"/>"
        }
        Icon::Edit => {
            "<path d=\"M12 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7\"/><path d=\"M18.375 2.625a1 1 0 0 1 3 3l-9.013 9.014a2 2 0 0 1-.853.505l-2.873.84a.5.5 0 0 1-.62-.62l.84-2.873a2 2 0 0 1 .506-.852z\"/>"
        }
        Icon::Trash => {
            "<path d=\"M3 6h18\"/><path d=\"M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6\"/><path d=\"M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2\"/>"
        }
        Icon::Key => {
            "<circle cx=\"7.5\" cy=\"15.5\" r=\"5.5\"/><path d=\"m21 2-9.6 9.6\"/><path d=\"m15.5 7.5 3 3L22 7l-3-3\"/>"
        }
        Icon::Download => {
            "<path d=\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\"/><polyline points=\"7 10 12 15 17 10\"/><line x1=\"12\" x2=\"12\" y1=\"15\" y2=\"3\"/>"
        }
    }
}

pub(super) const BRAND: &str = include_str!("../../assets/lumi.svg");

pub(super) fn icon(
    name: Icon,
    size: f32,
    color: impl IntoReactive<AdaptiveColor> + 'static,
) -> Svg {
    let markup = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"24\" height=\"24\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\">{}</svg>",
        body(name)
    );
    svg(ImageSrc::svg_markup(&markup))
        .size(px(size))
        .text_color(color)
}

pub(super) fn brand(size: f32) -> Svg {
    svg(ImageSrc::svg_markup(BRAND)).size(px(size))
}
