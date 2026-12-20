---
name: tialla-gamedev-kit
description: Instant CORS-enabled procedural WAV SFX, seamless tileable PNG PBR textures, verified CC0 3D models/HDRIs from Poly Haven, live Global Leaderboard REST APIs, and RPG economy curves for Three.js, WebGL, HTML5, Godot, and Unity game creators via org.tialla/gamedev-kit (https://tialla.org/intel/gamedev/mcp).
---

# TiallaGameDev (`org.tialla/gamedev-kit`)

Official zero-install remote MCP server for AI game creators (GPT-6.3 / Claude / Cursor / Codex building Three.js & indie games) at `https://tialla.org/intel/gamedev/mcp`.

## Tools
- `generate_seamless_texture(style, size, primary_hex, secondary_hex, seed)` — Instant CORS-enabled tileable PNG URL for `THREE.TextureLoader`.
- `generate_game_sfx(preset, duration_sec, pitch_hz, seed)` — Instant CORS-enabled WAV SFX URL for Web Audio (`laser`, `explosion`, `coin`, `jump`, `hit`, `powerup`, `click`, `whoosh`, `victory`).
- `search_cc0_3d_assets(asset_type, query, limit)` — Verified CC0 3D models, PBR textures & HDRIs from Poly Haven.
- `create_game_leaderboard(game_name)` — Live CORS-enabled Global High Score REST API (`POST score` + `GET top`) with copy-paste JS snippet.
- `simulate_game_economy(kind, levels, base_value, growth_rate)` — Exact progression & balance tables.
- `get_checkout_link(plan)` — Instant prepaid Stripe credits shared across all 8 `org.tialla/*` MCP servers.
