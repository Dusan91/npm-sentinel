import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';

const darwinProbe = String.raw`
import fcntl, os, select, signal, subprocess, sys, tempfile, time

root, node = sys.argv[1], sys.argv[2]
parents = []
workers = set()
parent_source = r'''import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { WorkerManager } from './src/mcp/worker-manager.ts';
const lockFd = Number(process.env.NPM_SENTINEL_TEST_FD);
const parentStat = fs.fstatSync(lockFd);
process.stdout.write('PARENT:' + parentStat.dev + ':' + parentStat.ino + '\n');
const workerSource = "process.on('message',()=>{const fs=require('node:fs'),s=fs.fstatSync(4);process.stdout.write('WORKER_STDOUT_MUST_NOT_MIX');process.stderr.write('READY:'+s.dev+':'+s.ino+'\\n')});process.on('SIGTERM',()=>{});setInterval(()=>{},1000)";
const manager = new WorkerManager(process.cwd(), 120000, ((command, args, options) => {
  const child = spawn(process.execPath, ['-e', workerSource], { stdio: options.stdio });
  process.stdout.write('WORKER_PID:' + child.pid + '\n');
  child.stderr.once('data', (chunk) => process.stdout.write('WORKER_READY:' + child.pid + ':' + String(chunk).trim() + '\n'));
  return child;
}), lockFd);
void manager.run('scan_package', { path: 'synthetic-a.json' }, new AbortController().signal).catch(()=>{});
void manager.run('scan_package', { path: 'synthetic-b.json' }, new AbortController().signal).catch(()=>{});
const keepAlive = setInterval(() => {}, 1000);
process.once('SIGTERM', () => { void manager.close().finally(() => { clearInterval(keepAlive); process.exit(0); }); });
'''

def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False

def wait_pid_exit(pid, detail):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return
        time.sleep(0.01)
    raise RuntimeError('process termination was not confirmed: ' + detail + ' pid=' + str(pid))

def kill_worker(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    wait_pid_exit(pid, 'worker')
    workers.discard(pid)

def kill_parent(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=5)
    if proc in parents:
        parents.remove(proc)

def cleanup():
    failures = []
    for pid in list(workers):
        try:
            kill_worker(pid)
        except Exception as error:
            failures.append(str(error))
    for proc in list(parents):
        try:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait(timeout=5)
            parents.remove(proc)
        except Exception as error:
            failures.append(str(error))
    if failures:
        raise RuntimeError('synthetic process cleanup failed: ' + '; '.join(failures))

def lock_available(path, expected):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        stat = os.fstat(fd)
        if (stat.st_dev, stat.st_ino) != expected:
            raise RuntimeError('competitor opened a different file')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
    finally:
        os.close(fd)

def start(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    proc = None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        supervisor = os.fstat(fd)
        expected = (supervisor.st_dev, supervisor.st_ino)
        env = dict(os.environ, NPM_SENTINEL_TEST_FD=str(fd))
        proc = subprocess.Popen([node, '--input-type=module', '--import', 'tsx', '--eval', parent_source], cwd=root,
                                env=env, pass_fds=(fd,), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=False)
        parents.append(proc)
    finally:
        os.close(fd)
    if proc is None or proc.stdout is None:
        raise RuntimeError('synthetic MCP parent failed to start')

    workers_for_parent = []
    identities = []
    pending = b''
    deadline = time.monotonic() + 10
    while (len(workers_for_parent) < 2 or len(identities) < 3) and time.monotonic() < deadline:
        ready, _, _ = select.select([proc.stdout], [], [], max(0, deadline - time.monotonic()))
        if not ready:
            break
        pending += os.read(proc.stdout.fileno(), 4096)
        while b'\n' in pending:
            raw_line, pending = pending.split(b'\n', 1)
            line = raw_line.decode('utf8').strip()
            fields = line.split(':')
            if fields[0] == 'PARENT' and len(fields) == 3:
                identities.append(('parent', int(fields[1]), int(fields[2])))
            elif fields[0] == 'WORKER_PID' and len(fields) == 2:
                pid = int(fields[1]); workers.add(pid); workers_for_parent.append(pid)
            elif fields[0] == 'WORKER_READY' and len(fields) == 5 and fields[2] == 'READY':
                identities.append(('worker', int(fields[3]), int(fields[4])))
            else:
                raise RuntimeError('unexpected MCP parent output: ' + line)

    if len(workers_for_parent) != 2 or len(set(workers_for_parent)) != 2 or len(identities) != 3:
        raise RuntimeError('two workers did not report descriptor readiness')
    path_stat = os.stat(path)
    if (path_stat.st_dev, path_stat.st_ino) != expected or any((dev, ino) != expected for _, dev, ino in identities):
        raise RuntimeError('descriptor identity mismatch: owner=' + repr(expected) + ' processes=' + repr(identities) + ' path=' + repr((path_stat.st_dev, path_stat.st_ino)))
    return proc, workers_for_parent, expected

def concurrent_acquisition(path):
    initial = os.stat(path)
    source = "import fcntl,os,sys;fd=os.open(sys.argv[1],os.O_RDWR);s=os.fstat(fd);assert (s.st_dev,s.st_ino)==(int(sys.argv[2]),int(sys.argv[3]));\ntry:\n fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);print('OWNER',flush=True);sys.stdin.buffer.read(1);sys.exit(0)\nexcept BlockingIOError:\n print('BLOCKED',flush=True);sys.exit(1)\nfinally:\n os.close(fd)"
    contenders = [subprocess.Popen([sys.executable, '-c', source, path, str(initial.st_dev), str(initial.st_ino)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for _ in range(2)]
    try:
        outcomes = []
        for contender in contenders:
            assert contender.stdout is not None
            ready, _, _ = select.select([contender.stdout], [], [], 5)
            if not ready:
                raise RuntimeError('concurrent contender did not report')
            outcomes.append(contender.stdout.readline().strip())
        if sorted(outcomes) != ['BLOCKED', 'OWNER']:
            raise RuntimeError('concurrent exclusive acquisition result: ' + repr(outcomes))
        for contender in contenders:
            if contender.poll() is None and contender.stdin is not None:
                contender.stdin.write('x'); contender.stdin.flush(); contender.stdin.close()
        for contender in contenders:
            contender.wait(timeout=5)
    finally:
        for contender in contenders:
            if contender.poll() is None:
                contender.kill()
            contender.wait(timeout=5)

def normal_probe():
    with tempfile.TemporaryDirectory(prefix='npm-sentinel-darwin-lock-') as directory:
        path = os.path.join(directory, 'session.lock')
        open(path, 'a').close()
        concurrent_acquisition(path)
        for iteration in range(3):
            parent, child_pids, expected = start(path)
            if lock_available(path, expected):
                raise RuntimeError('lock available while owner and workers are alive')
            kill_worker(child_pids[0])
            if parent.poll() is not None:
                raise RuntimeError('parent exited before parent-only lock retention check')
            if lock_available(path, expected):
                raise RuntimeError('worker SIGKILL released lock while parent still owned descriptor')
            kill_worker(child_pids[1])
            if parent.poll() is not None:
                raise RuntimeError('parent exited before final worker-kill retention check')
            if lock_available(path, expected):
                raise RuntimeError('last worker SIGKILL released lock while parent still owned descriptor')
            kill_parent(parent)
            if not lock_available(path, expected):
                raise RuntimeError('lock remained after parent final descriptor close')

            parent, child_pids, expected = start(path)
            if lock_available(path, expected):
                raise RuntimeError('lock unavailable after second owner acquisition')
            kill_parent(parent)
            if lock_available(path, expected):
                raise RuntimeError('parent SIGKILL released lock while workers retained descriptors')
            kill_worker(child_pids[0])
            if lock_available(path, expected):
                raise RuntimeError('peer worker descriptor did not retain lock')
            kill_worker(child_pids[1])
            if not lock_available(path, expected):
                raise RuntimeError('lock remained after last worker descriptor close')

def intentional_failure_cleanup_probe():
    with tempfile.TemporaryDirectory(prefix='npm-sentinel-darwin-cleanup-') as directory:
        path = os.path.join(directory, 'session.lock')
        open(path, 'a').close()
        parent, child_pids, expected = start(path)
        observed_failure = False
        try:
            assert False, 'intentional synthetic assertion failure'
        except AssertionError:
            observed_failure = True
        finally:
            cleanup()
        if not observed_failure or parent.poll() is None or any(pid_alive(pid) for pid in child_pids):
            raise RuntimeError('finally cleanup did not confirm all synthetic process exits')
        if not lock_available(path, expected):
            raise RuntimeError('finally cleanup left an inherited lock descriptor open')
        print('intentional assertion cleanup and final descriptor release passed')

try:
    if len(sys.argv) > 3 and sys.argv[3] == 'cleanup-failure':
        intentional_failure_cleanup_probe()
    else:
        normal_probe()
        print('Darwin flock lifecycle probes passed (three rounds, both kill orders)')
finally:
    cleanup()
`;

function runProbe(root: string, mode?: string) {
  return spawnSync('python3', ['-c', darwinProbe, root, process.execPath, ...(mode ? [mode] : [])], {
    cwd: root, encoding: 'utf8', timeout: 30_000, maxBuffer: 1_048_576,
  });
}

describe('Darwin inherited lock descriptor lifecycle', () => {
  it.skipIf(process.platform !== 'darwin')('checks retention, identity, process cleanup, and failed-assertion cleanup', () => {
    const root = process.cwd();
    const normal = runProbe(root);
    expect(normal.error).toBeUndefined();
    expect(normal.status, `${normal.stdout}\n${normal.stderr}`).toBe(0);
    expect(normal.stdout).toContain('Darwin flock lifecycle probes passed');

    const failureCleanup = runProbe(root, 'cleanup-failure');
    expect(failureCleanup.error).toBeUndefined();
    expect(failureCleanup.status, `${failureCleanup.stdout}\n${failureCleanup.stderr}`).toBe(0);
    expect(failureCleanup.stdout).toContain('intentional assertion cleanup and final descriptor release passed');
  });
});
