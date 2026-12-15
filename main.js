const { app, BrowserWindow } = require('electron');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

// Note: Desktop preview launcher only. iOS devices cannot run Electron;
// open ios/AAServicePort.xcodeproj in Xcode to deploy the native iOS UDP app
// (supporting both AA Service Port Gateway and AA Lighthouse modes on iPhone/iPad).

let caddyProcess;

function startCaddy() {
    const basePath = app.isPackaged
        ? process.resourcesPath
        : __dirname;

    const caddyBin = process.platform === 'win32' ? 'caddy.exe' : 'caddy';
    const exe = path.join(basePath, 'caddy', caddyBin);
    const cfg = path.join(basePath, 'caddy', 'Caddyfile');

    if (!fs.existsSync(exe) || !fs.existsSync(cfg)) {
        console.log('Caddy binary/config not present; running HTTP/UDP without Caddy:', exe);
        return;
    }

    console.log('Starting Caddy:', exe);

    caddyProcess = spawn(
        exe,
        ['run', '--config', cfg],
        {
            windowsHide: true
        }
    );

    caddyProcess.stdout.on('data', data =>
        console.log('[CADDY]', data.toString())
    );

    caddyProcess.stderr.on('data', data =>
        console.error('[CADDY]', data.toString())
    );

    caddyProcess.on('error', err =>
        console.error('Caddy failed:', err)
    );
}

function createWindow() {
    const win = new BrowserWindow({
        width: 430,
        height: 860,
        icon: path.join(__dirname, 'logo.ico')
    });

    win.webContents.on('did-fail-load',
        (event, code, desc) => {
            console.error(
                'LOAD FAILED:',
                code,
                desc
            );
        });

    win.loadURL('http://localhost:3000');
}

app.commandLine.appendSwitch('ignore-certificate-errors');

app.whenReady().then(async () => {
    startCaddy();

    await new Promise(resolve =>
        setTimeout(resolve, 1000)
    );

    if (process.argv.includes('--lighthouse')) {
        process.env.AA_ROLE = 'AA_LIGHTHOUSE';
    } else {
        process.env.AA_ROLE = 'AA_SERVICE_PORT';
    }

    console.log('AA Role =', process.env.AA_ROLE);

    require('./server.js');

    await new Promise(resolve =>
        setTimeout(resolve, 800)
    );

    createWindow();

    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) {
            createWindow();
        }
    });
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
        app.quit();
    }
});

app.on('before-quit', () => {
    if (caddyProcess) {
        caddyProcess.kill();
    }
});
