package com.harshit.deeppacketinspection.types;

/**
 * Application classification types detected via DPI.
 * Mirrors the C++ AppType enum.
 */
public enum AppType {
    UNKNOWN,
    HTTP,
    HTTPS,
    DNS,
    TLS,
    QUIC,
    // Specific applications (detected via SNI)
    GOOGLE,
    FACEBOOK,
    YOUTUBE,
    TWITTER,
    INSTAGRAM,
    NETFLIX,
    AMAZON,
    MICROSOFT,
    APPLE,
    WHATSAPP,
    TELEGRAM,
    TIKTOK,
    SPOTIFY,
    ZOOM,
    DISCORD,
    GITHUB,
    CLOUDFLARE;

    /**
     * Convert an SNI/domain to an application type by matching known patterns.
     */
    public static AppType fromSni(String sni) {
        if (sni == null || sni.isEmpty()) return UNKNOWN;

        String lower = sni.toLowerCase();

        // YouTube (check before Google since YouTube domains contain google-owned CDN patterns)
        if (lower.contains("youtube") || lower.contains("ytimg") ||
                lower.contains("youtu.be") || lower.contains("yt3.ggpht")) {
            return YOUTUBE;
        }

        // Google
        if (lower.contains("google") || lower.contains("gstatic") ||
                lower.contains("googleapis") || lower.contains("ggpht") ||
                lower.contains("gvt1")) {
            return GOOGLE;
        }

        // Instagram (check before Facebook since both are Meta)
        if (lower.contains("instagram") || lower.contains("cdninstagram")) {
            return INSTAGRAM;
        }

        // WhatsApp
        if (lower.contains("whatsapp") || lower.contains("wa.me")) {
            return WHATSAPP;
        }

        // Facebook/Meta
        if (lower.contains("facebook") || lower.contains("fbcdn") ||
                lower.contains("fb.com") || lower.contains("fbsbx") ||
                lower.contains("meta.com")) {
            return FACEBOOK;
        }

        // Twitter/X
        if (lower.contains("twitter") || lower.contains("twimg") ||
                lower.contains("x.com") || lower.contains("t.co")) {
            return TWITTER;
        }

        // Netflix
        if (lower.contains("netflix") || lower.contains("nflxvideo") ||
                lower.contains("nflximg")) {
            return NETFLIX;
        }

        // Amazon
        if (lower.contains("amazon") || lower.contains("amazonaws") ||
                lower.contains("cloudfront") || lower.contains("aws")) {
            return AMAZON;
        }

        // Microsoft
        if (lower.contains("microsoft") || lower.contains("msn.com") ||
                lower.contains("office") || lower.contains("azure") ||
                lower.contains("live.com") || lower.contains("outlook") ||
                lower.contains("bing")) {
            return MICROSOFT;
        }

        // Apple
        if (lower.contains("apple") || lower.contains("icloud") ||
                lower.contains("mzstatic") || lower.contains("itunes")) {
            return APPLE;
        }

        // Telegram
        if (lower.contains("telegram") || lower.contains("t.me")) {
            return TELEGRAM;
        }

        // TikTok
        if (lower.contains("tiktok") || lower.contains("tiktokcdn") ||
                lower.contains("musical.ly") || lower.contains("bytedance")) {
            return TIKTOK;
        }

        // Spotify
        if (lower.contains("spotify") || lower.contains("scdn.co")) {
            return SPOTIFY;
        }

        // Zoom
        if (lower.contains("zoom")) {
            return ZOOM;
        }

        // Discord
        if (lower.contains("discord") || lower.contains("discordapp")) {
            return DISCORD;
        }

        // GitHub
        if (lower.contains("github") || lower.contains("githubusercontent")) {
            return GITHUB;
        }

        // Cloudflare
        if (lower.contains("cloudflare") || lower.contains("cf-")) {
            return CLOUDFLARE;
        }

        // If SNI present but not recognized → still HTTPS
        return HTTPS;
    }
}
