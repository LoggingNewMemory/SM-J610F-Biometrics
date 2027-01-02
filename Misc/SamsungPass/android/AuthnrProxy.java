import android.os.Binder;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.RemoteException;
import java.lang.reflect.Method;

/**
 * Root Binder proxy for Samsung's SemAuthnrService.
 *
 * The patched (re-signed) AuthFramework no longer holds the platform-signature
 * REQUEST_AUTHNR_SERVICE permission. This small root process forwards its
 * transactions to the real system service while keeping the original
 * interface token and Parcel payload intact (including file descriptors).
 */
public class AuthnrProxy extends Binder {
    private final IBinder real;

    AuthnrProxy(IBinder real) {
        this.real = real;
    }

    @Override
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
            throws RemoteException {
        return real.transact(code, data, reply, flags);
    }

    public static void main(String[] args) throws Exception {
        Class<?> serviceManager = Class.forName("android.os.ServiceManager");
        Method getService = serviceManager.getMethod("getService", String.class);
        Method addService = serviceManager.getMethod("addService", String.class, IBinder.class);

        IBinder real = null;
        for (int i = 0; i < 300 && real == null; i++) {
            real = (IBinder) getService.invoke(null, "SemAuthnrService");
            if (real == null) Thread.sleep(200);
        }
        if (real == null) {
            System.err.println("AuthnrProxy: SemAuthnrService unavailable");
            System.exit(1);
        }
        addService.invoke(null, "KanaAuthnrService", new AuthnrProxy(real));
        System.out.println("AuthnrProxy: KanaAuthnrService registered");
        System.out.flush();
        Looper.prepare();
        Looper.loop();
    }
}
