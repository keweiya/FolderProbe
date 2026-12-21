package com.keweiya.folderprobe;

import android.util.Log;

import io.github.libxposed.api.XposedModule;

/** libxposed API 102 entry point. All real work happens in libfolderprobe.so (native_init). */
public final class FolderProbeModule extends XposedModule {
    private static final String TAG = "FolderProbe";

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        try {
            Log.i(TAG, "module loaded process=" + param.getProcessName()
                    + " framework=" + getFrameworkName() + " " + getFrameworkVersion());
        } catch (Throwable t) {
            Log.e(TAG, "onModuleLoaded log failed", t);
        }
    }

    @Override
    public void onPackageReady(PackageReadyParam param) {
        try {
            Log.i(TAG, "package ready pkg=" + param.getPackageName()
                    + " first=" + param.isFirstPackage());
        } catch (Throwable t) {
            Log.e(TAG, "onPackageReady log failed", t);
        }
    }
}
