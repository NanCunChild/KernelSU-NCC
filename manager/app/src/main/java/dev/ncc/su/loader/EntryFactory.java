package dev.ncc.su.loader;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Process;
import android.system.Os;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import dalvik.system.DexClassLoader;

/**
 * API 29+ component loader. Resources, manifest and executable native libraries
 * stay in the installed APK. Only the manager's DEX files move into the payload.
 * Uses the public component-factory API: no ActivityThread or LoadedApk patches.
 * The signed bootstrap pins the payload digest; no network code is downloaded.
 */
public final class EntryFactory extends AppComponentFactory {
    private static final long MAX_PAYLOAD_BYTES = 128L * 1024 * 1024;

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader original, ApplicationInfo info) {
        // The full APK is a useful independent fallback and uses the same manifest.
        if (RuntimeSpec.SHA256.isEmpty()) return original;
        try {
            File runtime = prepareRuntime(info);
            return new DexClassLoader(runtime.getAbsolutePath(), runtime.getParent(),
                    info.nativeLibraryDir, original);
        } catch (Exception e) {
            throw new IllegalStateException("NCCSU runtime verification/loading failed; "
                    + "reinstall the matching signed NCCSU build", e);
        }
    }

    private static File prepareRuntime(ApplicationInfo info) throws Exception {
        File cache = new File(info.dataDir, "code_cache");
        ensureDirectory(cache, info.uid);
        File directory = new File(cache, "ncc-runtime");
        ensureDirectory(directory, info.uid);
        File target = new File(directory, RuntimeSpec.SHA256 + ".jar");
        File lockPath = new File(directory, "runtime.lock");
        // RootService creates a package Context too. Do not leave root-owned
        // cache files that prevent the normal application from starting later.
        try (RandomAccessFile lockFile = new RandomAccessFile(lockPath, "rw")) {
            setOwnerWhenRoot(lockPath, info.uid);
            try (FileLock ignored = lockFile.getChannel().lock()) {
                if (target.isFile() && RuntimeSpec.SHA256.equals(digest(target))) {
                    makeReadOnly(target);
                    return target;
                }
                File temporary = File.createTempFile("runtime-", ".jar", directory);
                try {
                    setOwnerWhenRoot(temporary, info.uid);
                    try (ZipFile apk = new ZipFile(info.sourceDir)) {
                        ZipEntry entry = apk.getEntry(RuntimeSpec.ASSET);
                        if (entry == null || entry.getSize() < 0 || entry.getSize() > MAX_PAYLOAD_BYTES) {
                            throw new IOException("Missing or oversized NCCSU runtime");
                        }
                        try (InputStream in = apk.getInputStream(entry);
                             FileOutputStream out = new FileOutputStream(temporary)) {
                            // Android 14+ requires dynamically loaded code to be read-only.
                            // Open the descriptor first, then remove write permission.
                            makeReadOnly(temporary);
                            byte[] buffer = new byte[32768];
                            long total = 0;
                            int count;
                            while ((count = in.read(buffer)) != -1) {
                                total += count;
                                if (total > MAX_PAYLOAD_BYTES) throw new IOException("Runtime too large");
                                out.write(buffer, 0, count);
                            }
                            if (total != entry.getSize()) throw new IOException("Truncated runtime");
                            out.getFD().sync();
                        }
                    }
                    if (!RuntimeSpec.SHA256.equals(digest(temporary))) {
                        throw new SecurityException("NCCSU runtime digest mismatch");
                    }
                    Files.move(temporary.toPath(), target.toPath(),
                            StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                    return target;
                } finally {
                    Files.deleteIfExists(temporary.toPath());
                }
            }
        }
    }

    private static void ensureDirectory(File path, int uid) throws Exception {
        if (!path.isDirectory() && !path.mkdirs()) throw new IOException("Cannot create runtime cache");
        setOwnerWhenRoot(path, uid);
    }

    private static void setOwnerWhenRoot(File path, int uid) throws Exception {
        if (Process.myUid() == 0) Os.chown(path.getAbsolutePath(), uid, uid);
    }

    private static void makeReadOnly(File path) throws Exception {
        Os.chmod(path.getAbsolutePath(), 0400);
    }

    private static String digest(File file) throws IOException, NoSuchAlgorithmException {
        MessageDigest hash = MessageDigest.getInstance("SHA-256");
        try (InputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[32768];
            int count;
            while ((count = input.read(buffer)) != -1) hash.update(buffer, 0, count);
        }
        StringBuilder result = new StringBuilder(64);
        for (byte b : hash.digest()) result.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
        return result.toString();
    }

    private static AppComponentFactory delegate(ClassLoader loader) {
        try {
            // Preserve AndroidX CompatWrapped behavior for activities/providers.
            return (AppComponentFactory) loader.loadClass("androidx.core.app.CoreComponentFactory")
                    .getDeclaredConstructor().newInstance();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("NCCSU component factory is unavailable", e);
        }
    }

    @Override
    public Application instantiateApplication(ClassLoader cl, String name)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate(cl).instantiateApplication(cl, name);
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String name, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate(cl).instantiateActivity(cl, name, intent);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String name, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate(cl).instantiateService(cl, name, intent);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String name, Intent intent)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate(cl).instantiateReceiver(cl, name, intent);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String name)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate(cl).instantiateProvider(cl, name);
    }
}
