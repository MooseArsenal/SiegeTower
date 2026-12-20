# Bundled fonts

Fraunces, IBM Plex Sans and IBM Plex Mono (latin subsets, woff2), served from the
app's own origin so the UI makes no request to a font CDN. All three families
are licensed under the SIL Open Font License 1.1.

`../fonts.css` declares the faces. IBM Plex ships here in two weights per family
(Sans 400 and 600, Mono 400 and 500); each face declares the weight range it
covers, so the other weights the UI uses resolve to the nearest bundled file.
