/*
 * Copyright IBM Corp. 2026
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms provided by IBM in the LICENSE file that accompanied
 * this code, including the "Classpath" Exception described therein.
 */

package ibm.jceplus.junit.tests;

import com.ibm.crypto.plus.provider.OpenJCEPlus;
import com.ibm.crypto.plus.provider.OpenJCEPlusFIPS;
import ibm.jceplus.junit.base.BaseTestAESKeyWrap;
import ibm.jceplus.junit.tests.parameters.resolvers.ProviderListParameterResolver;
import java.security.Provider;
import java.security.Security;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.Parameter;
import org.junit.jupiter.params.ParameterizedClass;
import org.junit.jupiter.params.provider.MethodSource;

@Tag(Tags.OPENJCEPLUS_NAME)
@Tag(Tags.OPENJCEPLUS_FIPS_NAME)
@Tag(Tags.OPENJCEPLUS_OPENSSL_NAME)
@Tag(Tags.MULTITHREAD_NAME)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@ExtendWith(ProviderListParameterResolver.class)
@ParameterizedClass
@MethodSource("ibm.jceplus.junit.tests.TestArguments#getEnabledProviders")
public class TestAESKeyWrap extends BaseTestAESKeyWrap {

    @Parameter(0)
    TestProvider provider;

    @BeforeEach
    public void beforeEach() throws Exception {
        Provider p = Security.getProvider(provider.getProviderName());
        if (p == null) {
            switch (provider) {
                case OpenJCEPlus:
                case OpenJCEPlus_OpenSSL:
                case OpenJCEPlus_OCK:
                    p = new OpenJCEPlus();
                    if (provider.getConfigFile() != null) {
                        p = ((OpenJCEPlus) p).configure(provider.getConfigFile());
                    }
                    break;
                case OpenJCEPlusFIPS:
                    p = new OpenJCEPlusFIPS();
                    break;
                default:
                    throw new Exception("Provider not supported: " + provider.getProviderName());
            }
            Security.insertProviderAt(p, 0);
        }
        setProviderName(provider.getProviderName());
        setInteropProviderName(TestProvider.SunJCE.getProviderName());
    }
}
