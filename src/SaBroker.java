import android.content.Context;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.net.IpSecTransform;
import android.os.Looper;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;

/**
 * Standalone IpSecManager broker launched with app_process.
 * Creates an ESP-in-UDP transport SA and holds it open until stdin closes.
 */
public final class SaBroker {
    private static final byte[] GRO_KEY = new byte[] {
            0x53,0x48,0x49,0x46,0x54,0x5f,0x4b,0x45,0x59,0x5f,
            0x50,0x4f,0x43,0x21,0x21,0x21,(byte)0xca,(byte)0xfe,(byte)0xba,(byte)0xbe
    };

    private SaBroker() {}

    private static Context systemContext() throws Exception {
        Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Method systemMain = at.getMethod("systemMain");
        Object thread = systemMain.invoke(null);
        Method getSystemContext = at.getMethod("getSystemContext");
        return (Context) getSystemContext.invoke(thread);
    }

    public static void main(String[] args) throws Exception {
        int senderPort = args.length > 0 ? Integer.parseInt(args[0]) : 0;
        Context ctx = systemContext();
        if (ctx == null) throw new IllegalStateException("no system context");
        IpSecManager ipsec = (IpSecManager) ctx.getSystemService(Context.IPSEC_SERVICE);
        if (ipsec == null) throw new IllegalStateException("IpSecManager unavailable");

        IpSecManager.UdpEncapsulationSocket encap = null;
        IpSecManager.SecurityParameterIndex spi = null;
        IpSecTransform transform = null;
        try {
            encap = ipsec.openUdpEncapsulationSocket();
            InetAddress lo = InetAddress.getByName("127.0.0.1");
            spi = ipsec.allocateSecurityParameterIndex(lo);
            if (senderPort == 0) {
                try (java.net.DatagramSocket s = new java.net.DatagramSocket(0, lo)) {
                    senderPort = s.getLocalPort();
                }
            }
            transform = new IpSecTransform.Builder(ctx)
                    .setAuthenticatedEncryption(new IpSecAlgorithm(
                            IpSecAlgorithm.AUTH_CRYPT_AES_GCM, GRO_KEY, 128))
                    .setIpv4Encapsulation(encap, senderPort)
                    .buildTransportModeTransform(lo, spi);
            System.out.printf("DC_SA port=%d spi=%08x sender=%d%n",
                    encap.getPort(), spi.getSpi(), senderPort);
            System.out.flush();

            InputStream in = System.in;
            byte[] buf = new byte[64];
            while (in.read(buf) >= 0) {
                // hold the transform open until the parent closes stdin
            }
        } finally {
            try { if (transform != null) transform.close(); } catch (Throwable ignored) {}
            try { if (spi != null) spi.close(); } catch (Throwable ignored) {}
            try { if (encap != null) encap.close(); } catch (Throwable ignored) {}
        }
    }
}
