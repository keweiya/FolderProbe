#!/usr/bin/env python3
"""Build FolderProbe APK without Gradle: aapt2 + javac + d8 + zip + zipalign + apksigner."""
import argparse
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APK = ROOT / 'apk'
LIBS = ROOT / 'libs'


def run(cmd, **kw):
    print('+', ' '.join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def find_sdk():
    for env in ('ANDROID_HOME', 'ANDROID_SDK_ROOT'):
        val = os.environ.get(env)
        if val and Path(val).is_dir():
            return Path(val)
    for c in ('/usr/local/lib/android/sdk', '/opt/android-sdk', str(Path.home() / 'Android/Sdk')):
        if Path(c).is_dir():
            return Path(c)
    raise SystemExit('Android SDK not found (set ANDROID_HOME)')


def pick_platform(sdk):
    jars = sorted(sdk.glob('platforms/*/android.jar'))
    if not jars:
        raise SystemExit('No platforms/*/android.jar in SDK')
    return jars[-1]


def pick_build_tools(sdk):
    dirs = [d for d in sdk.glob('build-tools/*')
            if (d / 'aapt2').exists() and (d / 'd8').exists() and (d / 'apksigner').exists()
            and (d / 'zipalign').exists()]
    if not dirs:
        raise SystemExit('No usable build-tools (need aapt2/d8/apksigner/zipalign)')
    return sorted(dirs, key=lambda p: tuple(int(x) if x.isdigit() else 0 for x in p.name.split('.')))[-1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True)
    ap.add_argument('--native', required=True, help='path to libfolderprobe.so (arm64)')
    ap.add_argument('--keystore', default=str(ROOT / 'keystore' / 'debug.keystore'))
    ap.add_argument('--alias', default='androiddebugkey')
    ap.add_argument('--ks-pass', default='android')
    ap.add_argument('--key-pass', default='android')
    ap.add_argument('--min-sdk', default='31')
    args = ap.parse_args()

    sdk = find_sdk()
    android_jar = pick_platform(sdk)
    bt = pick_build_tools(sdk)
    aapt2, d8, apksigner, zipalign = bt / 'aapt2', bt / 'd8', bt / 'apksigner', bt / 'zipalign'
    javac = Path(os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-17-openjdk')) / 'bin' / 'javac'
    if not javac.exists():
        javac = Path(shutil.which('javac'))

    work = ROOT / 'build'
    if work.exists():
        shutil.rmtree(work)
    for d in ('gen', 'classes', 'dex'):
        (work / d).mkdir(parents=True)

    # 1. resources
    compiled = work / 'compiled.zip'
    run([aapt2, 'compile', '--dir', APK / 'res', '-o', compiled])
    res_apk = work / 'resources.apk'
    run([aapt2, 'link', '-I', android_jar, '--manifest', APK / 'AndroidManifest.xml',
         '--java', work / 'gen', '--auto-add-overlay', '-o', res_apk, '-R', compiled])

    # 2. javac
    sources = sorted((APK / 'java').rglob('*.java')) + sorted((work / 'gen').rglob('*.java'))
    cp = [android_jar] + sorted(LIBS.glob('*.jar'))
    args_file = work / 'javac.args'
    args_file.write_text('\n'.join('"' + str(p) + '"' for p in sources) + '\n')
    run([javac, '-proc:none', '-source', '17', '-target', '17', '-encoding', 'UTF-8',
         '-cp', os.pathsep.join(str(p) for p in cp), '-d', work / 'classes', '@' + str(args_file)])

    # 3. d8
    program = work / 'program.jar'
    with zipfile.ZipFile(program, 'w') as jar:
        for cls in (work / 'classes').rglob('*.class'):
            jar.write(cls, cls.relative_to(work / 'classes').as_posix())
    run([d8, '--release', '--min-api', args.min_sdk, '--lib', android_jar,
         '--classpath', LIBS / 'libxposed-api-102.0.0.jar',
         '--output', work / 'dex', program])

    # 4. package
    unsigned = work / 'unsigned.apk'
    shutil.copyfile(res_apk, unsigned)
    with zipfile.ZipFile(unsigned, 'a') as z:
        for dex in sorted((work / 'dex').glob('classes*.dex')):
            z.write(dex, dex.name, compress_type=zipfile.ZIP_STORED)
        meta = APK / 'resources'
        for f in sorted(meta.rglob('*')):
            if f.is_file():
                z.write(f, f.relative_to(meta).as_posix(), compress_type=zipfile.ZIP_STORED)
        native = Path(args.native)
        z.write(native, 'lib/arm64-v8a/' + native.name, compress_type=zipfile.ZIP_STORED)

    # 5. zipalign (-p: page-align .so)
    aligned = work / 'aligned.apk'
    run([zipalign, '-p', '-f', '4', unsigned, aligned])

    # 6. sign
    ks = Path(args.keystore)
    if not ks.exists():
        ks.parent.mkdir(parents=True, exist_ok=True)
        run(['keytool', '-genkeypair', '-keystore', ks, '-alias', args.alias,
             '-keyalg', 'RSA', '-keysize', '2048', '-validity', '10000',
             '-storepass', args.ks_pass, '-keypass', args.key_pass,
             '-dname', 'CN=FolderProbe,O=Test,C=CN'])
    out = Path(args.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    run([apksigner, 'sign', '--ks', ks, '--ks-key-alias', args.alias,
         '--ks-pass', 'pass:' + args.ks_pass, '--key-pass', 'pass:' + args.key_pass,
         '--min-sdk-version', args.min_sdk,
         '--v1-signing-enabled', 'false', '--v2-signing-enabled', 'true',
         '--v3-signing-enabled', 'true', '--v4-signing-enabled', 'false',
         '--out', out, aligned])
    run([apksigner, 'verify', '--verbose', out])
    print('APK:', out)


if __name__ == '__main__':
    main()
