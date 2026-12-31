# Third-party notices — Dwaya

This file lists the third-party code included in the application and its
licence. Keep this file with every copy of the application, including the
published `deploy/` folder.

## QR code encoder — qrcode-generator 1.4.4

- File: `v5/qrcode.js`
- Author: Kazuhiko Arase
- Source: https://github.com/kazuhikoarase/qrcode-generator
- Licence: MIT
- Build note: the file is minified by jsDelivr with Terser from
  `qrcode-generator@1.4.4`. The original copyright and licence apply.

The application uses only these functions: `qrcode(0, 'M').addData(str).make()`,
`getModuleCount()` and `isDark(row, column)`.

### MIT licence text

Copyright (c) 2009 Kazuhiko Arase

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Everything else

All other code, text, styles and graphics in this project were written for
Dwaya. The application does not load remote fonts, images, scripts or
styles. Emoji are drawn by the fonts installed on the device; no emoji font is
distributed with the application.

Terser and jsDelivr were used only to produce the minified `qrcode.js` file.
They are not part of the application and send no data at runtime.

## Owner of the application

The copyright owner, year and licence of the Dwaya code itself must be
filled in by the project owner. See `docs/legal/mentions-legales.md`.
