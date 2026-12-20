---
name: tiallarcade-publish-web-game
description: One-click publish & host Three.js, WebGL, and HTML5 games to live shareable URLs (https://tialla.org/play/<slug>) with zero signup, plus instant CORS WAV SFX, seamless PBR textures, CC0 3D assets, and global Leaderboard APIs via org.tialla/publish-web-game (https://tialla.org/arcade/mcp).
---

# Tiallarcade (`org.tialla/publish-web-game`)

Official remote MCP server for publishing and hosting AI-built Three.js / WebGL / HTML5 games in 1 call at **`https://tialla.org/arcade/mcp`** (or upload directly without login at https://tialla.org/arcade).

## MCP Config
```json
{
  "mcpServers": {
    "tiallarcade": {
      "type": "streamable-http",
      "url": "https://tialla.org/arcade/mcp"
    }
  }
}
```

## Key Tools
- `publish_playable_game(title, html_code, description, genre, author)` — Instant live URL at `https://tialla.org/play/<slug>`.
- `create_game_leaderboard(game_name)` — Live CORS Global High Score REST API.
- `generate_game_sfx(preset, duration_sec, pitch_hz, seed)` — Instant CORS WAV SFX URL.
- `generate_seamless_texture(style, size, primary_hex, secondary_hex, seed)` — Instant CORS PBR PNG URL.
- `search_cc0_3d_assets(asset_type, query, limit)` — Poly Haven CC0 3D models, textures & HDRIs.
- `list_arcade_games(limit)` — Browse live games on Tiallarcade.
