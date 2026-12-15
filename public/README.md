# Operation Røv og Nøgler – Christmas 2026

## Install on a separate branch
Create a new GitHub branch named christmas-2026 from the current working main. Do not merge it into main.
Copy the contents of this ZIP's public/ and server/ folders into the corresponding folders on that branch. Replace public/index.html and server/server.js ONLY on that branch. The supplied server.js includes the fixed attempts endpoint and mounts the new Christmas routes. Leave all other files and existing runtime data unchanged. If the live server.js has additional edits compared with the provided December 15 snapshot, merge only the import and mountChristmas(app) line.

The files included are:
- public/index.html: temporary home page
- public/christmas.css: responsive design and original red typography
- public/christmas.js: countdown and password form
- public/christmas-background.png: approved image
- server/christmas.js: password verification and private video endpoint
- server/server.js: integrated server based on the supplied snapshot

No new npm dependencies are required. The existing package.json and package-lock.json stay untouched.

## Add video later
Put christmas-video.mp4 in the server/ folder, beside server.js, NOT the public/ folder. Until then, the correct password displays a success message indicating the video is coming soon. Once the video is added and deployed, the same password unlocks the player. The password is currently hardcoded in server/christmas.js; optionally override via CHRISTMAS_PASSWORD on Render. Avoid committing a real answer to a public repository.

The countdown ends on December 24, 2026 at 23:00 CET (22:00 UTC). Video unlock is independent of the countdown.

Test the branch before switching the Render service to it. Back up your original runtime passwords, solved state and attempts log before switching; ephemeral files can reset on deploy. Retain the persistent disk. To restore the original game, switch Render back to main. Do not change or delete the main branch.

Tests: JavaScript syntax checks and direct route-handler tests using a temporary fixture passed. HTTP end-to-end testing is blocked by local listening permissions; check the live deployment once installed.
