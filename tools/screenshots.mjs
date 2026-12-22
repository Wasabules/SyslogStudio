/**
 * Photograph the application for the site.
 *
 *   node tools/screenshots.mjs [name-filter]      then: node tools/webp.mjs
 *
 * The pictures are drawn by the native window itself, off screen
 * (internal/native/site_test.go, which holds the scenes), over the fixtures the
 * browser demo runs on. So the site cannot show an interface the product does
 * not actually produce, which is the whole point of the exercise; a mock-up
 * drawn in a design tool starts lying the first time a component changes.
 *
 * Each scene says what must be on screen before its picture is taken, and
 * fails otherwise: a picture of an empty list ships, and nobody notices.
 *
 * Needs what building the native window needs, and an OpenGL driver; the
 * software one of a machine without a screen will do.
 */
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, '..');
const outDir = join(repo, 'docs', 'assets', 'img');
const filter = process.argv[2] || '';

// Before the fixtures are read: they count nights in local time.
process.env.TZ = 'UTC';

const f = await import(pathToFileURL(join(repo, 'frontend', 'screenshots', 'fixtures.js')).href);

// The status bar says the version last released.
const version = spawnSync('git', ['describe', '--tags', '--abbrev=0', '--match', 'v*'], { cwd: repo, encoding: 'utf8' }).stdout.trim();

const work = mkdtempSync(join(tmpdir(), 'syslogstudio-site-'));
try {
  writeFileSync(join(work, 'fixtures.json'), JSON.stringify({
    Messages: f.MESSAGES,
    Stats: f.STATS,
    Status: f.SERVER_STATUS,
    Rules: f.ALERT_RULES,
    Alerts: f.ALERT_HISTORY,
    Sinks: f.NOTIFY_SINKS,
    Routes: f.NOTIFY_ROUTES,
    Deliveries: f.NOTIFY_LOG,
    Delivered: f.NOTIFY_STATS,
    Storage: f.STORAGE_STATS,
    StorageConfig: f.STORAGE_CONFIG,
    Simulator: f.SIMULATOR_CONFIG,
    Interfaces: f.NETWORK_INTERFACES,
    ImportFile: f.IMPORT_FILE,
    Import: f.IMPORT_PREVIEW,
    BackupConfig: f.BACKUP_CONFIG,
    BackupStatus: f.BACKUP_STATUS,
    Backups: f.BACKUP_LISTING,
    RecoveryKey: f.RECOVERY_KEY,
    Background: f.BACKGROUND_SETTINGS,
    Service: f.SYSTEM_SERVICE_RUNNING,
    ServiceLink: f.SERVICE_LINK_DRIVING,
    SourceDevices: f.SOURCE_DEVICES,
    SourceRules: f.SOURCE_RULES,
    SourceTemplates: f.SOURCE_TEMPLATES,
  }));

  const run = spawnSync(
    'go',
    ['test', './internal/native', '-count=1', '-run', `^TestSitePictures$/${filter}`],
    { cwd: repo, stdio: 'inherit', env: { ...process.env, SYSLOGSTUDIO_SITE: work, SYSLOGSTUDIO_SITE_VERSION: version } },
  );
  if (run.status !== 0) {
    console.error('Nothing was changed in docs/assets/img.');
    process.exitCode = 1;
  } else {
    const pictures = readdirSync(work).filter((n) => n.endsWith('.png'));
    for (const n of pictures) copyFileSync(join(work, n), join(outDir, n));
    console.log(`${pictures.length} images in docs/assets/img.`);
    if (!pictures.length) process.exitCode = 1;
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
