const fs = require('node:fs');
const path = require('node:path');

const markerPath = path.join(__dirname, 'install-ran.txt');
fs.writeFileSync(markerPath, 'Postinstall script executed', 'utf8');
