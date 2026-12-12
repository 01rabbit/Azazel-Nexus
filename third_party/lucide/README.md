# Lucide icons (vendored subset)

Source: the npm package `lucide-static` 1.89.0
(`https://registry.npmjs.org/lucide-static/-/lucide-static-1.89.0.tgz`,
sha512 integrity checked against the registry on 2026-12-09), ISC License
(see `LICENSE`, which also carries the MIT notice for icons derived from
Feather).

Only the icons the operator UI uses are kept, unchanged, in `icons/`.
`tools/ui_icon_sprite.py` turns them into the inline sprite in
`runtime/src/azazel_nexus_runtime/ui_static/index.html` (geometry only, with
the license text as a comment), so the UI loads nothing from outside and keeps
its four static files. To add an icon, copy its SVG from the same release into
`icons/`, add its name to `ICONS` in the tool, and run the tool.
