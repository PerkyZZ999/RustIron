//! Curated frontend and backend release layouts.

use std::{collections::BTreeMap, io};

use rustiron_contracts::approval::{AppDatabase, AppRuntime, AppTopology};
use serde::Serialize;

use AppDatabase::{None as NoDatabase, Postgresql18, Sqlite};
use AppRuntime::{Bun1V1, Node22V1, StaticV1};
use AppTopology::{BackendApi, FullstackDualSsr, FullstackSplit, StaticSpa};

#[derive(Serialize)]
pub(super) struct Preset {
    pub(super) name: &'static str,
    description: &'static str,
    pub(super) topology: AppTopology,
    pub(super) runtime: AppRuntime,
    pub(super) database: AppDatabase,
    pub(super) blue_green: bool,
    spa_fallback: bool,
    pub(super) frontend_dir: Option<&'static str>,
    pub(super) entrypoint: &'static str,
    pub(super) frontend_runtime: Option<AppRuntime>,
    pub(super) frontend_entrypoint: Option<&'static str>,
    pub(super) health_path: &'static str,
    route_prefixes: &'static [&'static str],
    sse_prefixes: &'static [&'static str],
}

const PRESETS: &[Preset] = &[
    Preset {
        name: "vite-elysia",
        description: "Vite/React SPA frontend + Bun/Elysia backend API (Caddy split, PostgreSQL 18, blue/green)",
        topology: FullstackSplit,
        runtime: Bun1V1,
        database: Postgresql18,
        blue_green: true,
        spa_fallback: true,
        frontend_dir: Some("frontend"),
        entrypoint: "backend/server.ts",
        frontend_runtime: None,
        frontend_entrypoint: None,
        health_path: "/api/health",
        route_prefixes: &["/api/"],
        sse_prefixes: &["/api/events/"],
    },
    Preset {
        name: "react-hono",
        description: "React/Vite SPA frontend + Node.js/Hono backend API (Caddy split, PostgreSQL 18, blue/green)",
        topology: FullstackSplit,
        runtime: Node22V1,
        database: Postgresql18,
        blue_green: true,
        spa_fallback: true,
        frontend_dir: Some("frontend"),
        entrypoint: "backend/dist/index.mjs",
        frontend_runtime: None,
        frontend_entrypoint: None,
        health_path: "/api/health",
        route_prefixes: &["/api/"],
        sse_prefixes: &[],
    },
    Preset {
        name: "nextjs-standalone",
        description: "Next.js standalone SSR frontend + Node.js/Bun API (dual SSR, PostgreSQL 18, blue/green)",
        topology: FullstackDualSsr,
        runtime: Node22V1,
        database: Postgresql18,
        blue_green: true,
        spa_fallback: false,
        frontend_dir: None,
        entrypoint: "backend/server.mjs",
        frontend_runtime: Some(Node22V1),
        frontend_entrypoint: Some("frontend/server.js"),
        health_path: "/api/health",
        route_prefixes: &["/api/"],
        sse_prefixes: &[],
    },
    Preset {
        name: "astro-ssr",
        description: "Astro SSR Node.js app (single runtime, SQLite or PostgreSQL 18)",
        topology: BackendApi,
        runtime: Node22V1,
        database: Sqlite,
        blue_green: true,
        spa_fallback: false,
        frontend_dir: None,
        entrypoint: "dist/server/entry.mjs",
        frontend_runtime: None,
        frontend_entrypoint: None,
        health_path: "/health",
        route_prefixes: &["/"],
        sse_prefixes: &[],
    },
    Preset {
        name: "tanstack-start",
        description: "TanStack Start SSR frontend + Bun API backend (dual SSR, PostgreSQL 18, blue/green)",
        topology: FullstackDualSsr,
        runtime: Bun1V1,
        database: Postgresql18,
        blue_green: true,
        spa_fallback: false,
        frontend_dir: None,
        entrypoint: "backend/index.ts",
        frontend_runtime: Some(Bun1V1),
        frontend_entrypoint: Some("frontend/server/index.mjs"),
        health_path: "/api/health",
        route_prefixes: &["/api/"],
        sse_prefixes: &["/api/events/"],
    },
    Preset {
        name: "static-spa",
        description: "Pure static SPA (Vite/React/Astro static, zero daemon, Caddy HTTP/3 + SPA fallback)",
        topology: StaticSpa,
        runtime: StaticV1,
        database: NoDatabase,
        blue_green: false,
        spa_fallback: true,
        frontend_dir: Some("frontend"),
        entrypoint: "",
        frontend_runtime: None,
        frontend_entrypoint: None,
        health_path: "/",
        route_prefixes: &[],
        sse_prefixes: &[],
    },
];

pub(super) fn lookup(name: &str) -> Result<&'static Preset, String> {
    PRESETS
        .iter()
        .find(|preset| preset.name == name)
        .ok_or_else(|| format!("unknown app preset {name}"))
}

pub(super) fn print(json: bool) -> io::Result<()> {
    if json {
        let values: BTreeMap<_, _> = PRESETS.iter().map(|preset| (preset.name, preset)).collect();
        let json = serde_json::to_value(values).map_err(io::Error::other)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json).map_err(io::Error::other)?
        );
    } else {
        for p in PRESETS {
            println!(
                "{:<18}  topology={:<18}  runtime={:<10}  db={:<13}  bg={}",
                p.name,
                p.topology.as_str(),
                p.runtime.as_str(),
                p.database.as_str(),
                if p.blue_green { "True" } else { "False" }
            );
            println!("                    {}", p.description);
        }
    }
    Ok(())
}
