package dev.ncc.validation;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.Parcelable;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.Callable;

/** Emulator-only app_process probe; never included in either release APK. */
public final class RuntimeProbe extends ContextWrapper implements Callable<Object[]> {
    private RuntimeProbe(Context context) { super(context); }
    @Override public Object[] call() { return new Object[] {getApplicationInfo().uid, false}; }

    public static void main(String[] args) throws Exception {
        if (android.os.Process.myUid() != 0) throw new IllegalStateException("Root emulator required");
        Looper.prepareMainLooper();
        Class<?> activityThread = Class.forName("android.app.ActivityThread");
        Object thread = activityThread.getMethod("systemMain").invoke(null);
        Context system = (Context) activityThread.getMethod("getSystemContext").invoke(thread);
        Context context = system.createPackageContext("dev.ncc.su",
                Context.CONTEXT_INCLUDE_CODE | Context.CONTEXT_IGNORE_SECURITY);
        ClassLoader loader = context.getClassLoader();
        System.out.println("LOADER=" + loader);
        String label = context.getApplicationInfo().loadLabel(context.getPackageManager()).toString();
        if (!label.equals("NCCSU")) throw new AssertionError("Unexpected label: " + label);
        System.out.println("LABEL=" + label);
        System.out.println("APPLICATION=" + loader.loadClass(context.getApplicationInfo().className));
        Class<?> natives = loader.loadClass("dev.ncc.su.Natives");
        Object singleton = null;
        for (Field field : natives.getDeclaredFields()) {
            if (field.getType() == natives && java.lang.reflect.Modifier.isStatic(field.getModifiers())) {
                field.setAccessible(true);
                singleton = field.get(null);
            }
        }
        if (singleton == null) throw new AssertionError("Native singleton missing");
        System.out.println("JNI_VERSION=" + natives.getMethod("getVersion").invoke(singleton));

        // Same package-Context/classloader/attach path used by libsu RootServerMain.
        Class<?> serviceClass = loader.loadClass(args[0]);
        Object service = serviceClass.getDeclaredConstructor().newInstance();
        Method attach = ContextWrapper.class.getDeclaredMethod("attachBaseContext", Context.class);
        attach.setAccessible(true);
        attach.invoke(service, new RuntimeProbe(context));
        IBinder binder = null;
        for (Method method : serviceClass.getDeclaredMethods()) {
            if (method.getReturnType() == IBinder.class && method.getParameterCount() == 1
                    && method.getParameterTypes()[0] == Intent.class) {
                method.setAccessible(true);
                binder = (IBinder) method.invoke(service, new Intent());
            }
        }
        if (binder == null) throw new AssertionError("PackageService did not bind");
        if (!binder.getInterfaceDescriptor().equals("dev.ncc.su.IPackageCatalog")) {
            throw new AssertionError("AIDL descriptor mismatch");
        }
        // Exercise the actual AIDL transaction and Parcelable response, not only class lookup.
        Parcel request = Parcel.obtain();
        Parcel response = Parcel.obtain();
        request.writeInterfaceToken(binder.getInterfaceDescriptor());
        request.writeInt(0);
        if (!binder.transact(IBinder.FIRST_CALL_TRANSACTION, request, response, 0)) {
            throw new AssertionError("Package query transaction rejected");
        }
        response.readException();
        if (response.readInt() != 1) throw new AssertionError("Missing package list");
        Class<?> sliceClass = loader.loadClass(args[1]);
        Parcelable.Creator<?> creator = (Parcelable.Creator<?>) sliceClass.getField("CREATOR").get(null);
        Object slice = creator.createFromParcel(response);
        List<?> packages = null;
        for (Field field : sliceClass.getDeclaredFields()) {
            if (List.class.isAssignableFrom(field.getType())) {
                field.setAccessible(true);
                packages = (List<?>) field.get(slice);
            }
        }
        if (packages == null || packages.isEmpty()) throw new AssertionError("Empty package response");
        boolean found = false;
        for (Object item : packages) {
            if (((PackageInfo) item).packageName.equals("dev.ncc.su")) found = true;
        }
        if (!found) throw new AssertionError("Self package missing");
        System.out.println("PACKAGE_SERVICE_COUNT=" + packages.size());
        System.out.println("RUNTIME_PROBE=PASS");
        request.recycle();
        response.recycle();
        System.exit(0);
    }
}
