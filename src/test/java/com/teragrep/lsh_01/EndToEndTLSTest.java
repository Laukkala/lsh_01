/*
  logstash-http-input to syslog bridge
  Copyright 2024 Suomen Kanuuna Oy

  Derivative Work of Elasticsearch
  Copyright 2012-2015 Elasticsearch

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/
package com.teragrep.lsh_01;

import com.teragrep.lsh_01.config.NettyConfig;
import com.teragrep.lsh_01.util.RelpServer;
import org.junit.jupiter.api.*;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.*;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CompletableFuture;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
public class EndToEndTLSTest {

    private RelpServer relpServer;
    private NettyConfig nettyConfig;
    private Thread program;
    private final String protocol = "TLSv1.3";
    private final Path keystorePath = Paths.get("src/test/resources/tls/keystore-server.jks");
    private final Path truststorePath = Paths.get("src/test/resources/tls/truststore.jks");
    private final String keystorePassword = "changeit";
    private final String truststorePassword = "changeit";

    @BeforeAll
    void setUp() throws InterruptedException {
        System.setProperty("tls.enabled", "true");
        System.setProperty("tls.serverTruststorePath", truststorePath.toString());
        System.setProperty("tls.serverKeystorePath", keystorePath.toString());
        System.setProperty("tls.serverKeystorePassword", keystorePassword);
        System.setProperty("tls.serverTruststorePassword", truststorePassword);
        System.setProperty("tls.protocol", protocol);
        System.setProperty("payload.splitType", "none");
        System.setProperty("security.authRequired", "false");
        System.setProperty("relp.port", "1601");

        // Start listening to HTTP-requests
        program = new Thread(() -> Main.main(new String[] {}));
        program.start();

        Thread.sleep(3000); // wait for netty to start up

        relpServer = new RelpServer();
        relpServer.setUpDefault();

        nettyConfig = new NettyConfig();
    }

    @AfterEach
    void reset() {
        relpServer.clear();
    }

    @AfterAll
    void tearDown() {
        System.clearProperty("payload.splitType");
        System.clearProperty("security.authRequired");
        System.clearProperty("relp.port");
        System.clearProperty("tls.enabled");
        System.clearProperty("tls.serverTruststorePath");
        System.clearProperty("tls.serverKeystorePath");
        System.clearProperty("tls.serverKeystorePassword");
        System.clearProperty("tls.serverTruststorePassword");
        System.clearProperty("tls.protocol");
        relpServer.tearDown();
        program.interrupt();
        Assertions.assertDoesNotThrow(() -> program.join());
    }

    // TLS-enabled connections should forward messages to RelpServer normally
    @Test
    public void testTLS() {

        final ArrayList<String> requestBodies = new ArrayList<>();

        // TLS setup
        Assertions.assertDoesNotThrow(() -> {
            SSLContext sslContext = createSSLContext();
            final HttpClient httpClient = HttpClient
                    .newBuilder()
                    .sslContext(sslContext)
                    .sslParameters(new SSLParameters())
                    .build();

            for (int i = 0; i < 100; i++) {
                final String requestBody = randomString();
                requestBodies.add(requestBody);

                final HttpRequest request = HttpRequest
                        .newBuilder(URI.create("https://" + nettyConfig.listenAddress + ":" + nettyConfig.listenPort))
                        .POST(HttpRequest.BodyPublishers.ofString(requestBody))
                        .build();

                final CompletableFuture<HttpResponse<String>> response = httpClient
                        .sendAsync(request, HttpResponse.BodyHandlers.ofString());

                final int statusCode = Assertions.assertDoesNotThrow(() -> response.get().statusCode());
                Assertions.assertEquals(200, statusCode);
            }

            final List<String> payloads = this.relpServer.payloads();

            Assertions.assertEquals(100, payloads.size());
            for (int i = 0; i < payloads.size(); i++) {
                Assertions.assertTrue(payloads.get(i).contains(requestBodies.get(i))); // all message bodies are correct
            }
        });
    }

    //TODO: move to static method or create test object for this?
    private SSLContext createSSLContext() throws NoSuchAlgorithmException, KeyStoreException, KeyManagementException,
            UnrecoverableKeyException, CertificateException, IOException {
        final SSLContext sslContext = SSLContext.getInstance(protocol);
        final KeyStore ks = KeyStore.getInstance("JKS");
        final KeyStore ts = KeyStore.getInstance("JKS");

        final File ksFile = new File(keystorePath.toUri());
        final File tsFile = new File(truststorePath.toUri());

        try (final FileInputStream ksFileIS = new FileInputStream(ksFile)) {
            try (final FileInputStream tsFileIS = new FileInputStream(tsFile)) {
                ts.load(tsFileIS, truststorePassword.toCharArray());
                final TrustManagerFactory tmf = TrustManagerFactory
                        .getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ts);

                ks.load(ksFileIS, keystorePassword.toCharArray());
                final KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(ks, keystorePassword.toCharArray());
                sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
            }
        }
        return sslContext;
    }

    private String randomString() {
        final int leftLimit = 97; // letter 'a'
        final int rightLimit = 122; // letter 'z'
        final int targetStringLength = 10;
        final Random random = new Random();

        return random
                .ints(leftLimit, rightLimit + 1)
                .limit(targetStringLength)
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append)
                .toString();
    }
}
