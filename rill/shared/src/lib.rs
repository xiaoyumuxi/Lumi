//! Shared Lumi profile, subscription, node and routing logic.
//! This library does not own a process, a JNI session or a VPN device.
pub mod config;
pub mod connectivity;
pub mod subscription;

pub mod rulesets;

pub mod backup;
pub mod runtime;
pub mod state;
pub mod egress;
pub mod tailscale;

/// Built-in HTTPS connectivity targets, aligned with the desktop target list.
pub const CONNECTIVITY_TARGETS: &[(&str, &str, &str)] = &[
    ("youtube", "YouTube", "https://www.youtube.com/"),
    ("cloudflare", "Cloudflare", "https://www.cloudflare.com/"),
    ("telegram", "Telegram", "https://web.telegram.org/"),
    ("bilibili", "Bilibili", "https://www.bilibili.com/"),
    ("bahamut", "巴哈姆特", "https://www.gamer.com.tw/"),
    ("chatgpt", "ChatGPT", "https://chatgpt.com/"),
    ("claude", "Claude", "https://claude.ai/"),
    ("disneyplus", "Disney+", "https://www.disneyplus.com/"),
    ("gemini", "Gemini", "https://gemini.google.com/"),
    ("netflix", "Netflix", "https://www.netflix.com/"),
    ("primevideo", "Prime Video", "https://www.primevideo.com/"),
    ("spotify", "Spotify", "https://www.spotify.com/"),
    ("tiktok", "TikTok", "https://www.tiktok.com/"),
    (
        "youtube-premium",
        "YouTube Premium",
        "https://www.youtube.com/premium",
    ),
    ("github", "GitHub", "https://github.com/"),
    ("google", "Google", "https://www.google.com/"),
];
