# Digital Signature & Message Authentication Online CT

This is a static GitHub Pages-ready online class test for **Digital Signature** and **Message Authentication**.

## Files

- `index.html`
- `style.css`
- `app.js`
- `.nojekyll`

## Modes

### Student Enter

- Camera required.
- Fullscreen requested.
- Tab switching, focus loss, fullscreen exit, copy/paste/context menu attempts are flagged.
- Camera is not recorded. The website keeps live camera preview and adds flags such as dark camera, no face, or multiple faces if supported by the browser.

### Teacher Enter

- No camera required.
- Requires teacher passcode.
- Every teacher-mode report is marked as **NOT VALID FOR STUDENT SUBMISSION**.
- If the same browser attempted Teacher Enter before Student Enter, the student report includes a high-severity flag.

Default teacher passcode is:

```text
CT-TEACHER-2026
```

You can change it in `app.js`:

```js
teacherPasscode: 'CT-TEACHER-2026'
```

## Launch on GitHub Pages

1. Create a public GitHub repository.
2. Upload `index.html`, `style.css`, `app.js`, `.nojekyll`, and `README.md` directly to the repository root.
3. Go to **Settings → Pages**.
4. Select **Deploy from a branch**.
5. Select **main** and **/root**.
6. Save.
7. Open the GitHub Pages URL.

## Important Security Warning

This is a static front-end website. It is suitable for classroom use, practice, and lightweight online CTs, but it is not tamper-proof. A technical student could modify browser-side JavaScript or result files.

For real secure collection, connect a backend such as Firebase, Supabase, Google Apps Script, or your own server.
