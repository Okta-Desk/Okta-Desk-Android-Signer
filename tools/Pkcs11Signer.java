import com.android.apksigner.ApkSignerTool;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Configure the trusted host's PKCS#11 driver using the public JDK 21 API. */
public class Pkcs11Signer {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) throw new IllegalArgumentException("Expected provider config and signing arguments");
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) throw new IllegalStateException("JDK PKCS#11 provider is missing");
        Provider token = base.configure(args[0]);
        if (Security.addProvider(token) == -1) throw new IllegalStateException("Conflicting provider name");
        List<String> command = new ArrayList<>(List.of("sign", "--ks", "NONE", "--ks-type", "PKCS11",
                "--ks-provider-name", token.getName()));
        command.addAll(Arrays.asList(args).subList(1, args.length));
        ApkSignerTool.main(command.toArray(String[]::new));
    }
}
