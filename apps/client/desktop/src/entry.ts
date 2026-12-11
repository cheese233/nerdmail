// Desktop entry: loads MDUI v2 + htmx 4 + Nunjucks adapter ONLY.
// Zero Service Worker, zero application JS — Tauri's initialization_script binds ctx.fetch to Rust Axum.
import "@nerdmail/ui-templates/styles.css";
import "@nerdmail/ui-templates/htmx-nunjucks";
