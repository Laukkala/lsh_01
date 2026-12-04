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
package com.teragrep.lsh_01.config;

import com.teragrep.lsh_01.HttpTransport;
import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import com.teragrep.lsh_01.StubSslContext;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManagerFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.*;
import java.security.cert.CertificateException;

public class TLSConfig {

    public final boolean enabled;
    public final String keystorePath;
    public final String keystorePassword;
    public final String truststorePath;
    public final String truststorePassword;
    public final String protocol;

    public final boolean relpEnabled;
    public final String relpKeystorePath;
    public final String relpKeystorePassword;
    public final String relpTruststorePath;
    public final String relpTruststorePassword;
    public final String relpProtocol;

    public final int sslHandshakeTimeout;

    public TLSConfig() {
        final PropertiesReaderUtilityClass propertiesReader = new PropertiesReaderUtilityClass(
                System.getProperty("properties.file", "etc/config.properties")
        );
        enabled = propertiesReader.getBooleanProperty("tls.enabled");
        keystorePath = propertiesReader.getStringProperty("tls.keystorePath");
        truststorePath = propertiesReader.getStringProperty("tls.truststorePath");
        truststorePassword = propertiesReader.getStringProperty("tls.truststorePassword");
        keystorePassword = propertiesReader.getStringProperty("tls.keystorePassword");
        protocol = propertiesReader.getStringProperty("tls.protocol");
        relpEnabled = propertiesReader.getBooleanProperty("relp.tls.enabled");
        relpKeystorePath = propertiesReader.getStringProperty("relp.tls.keystorePath");
        relpTruststorePath = propertiesReader.getStringProperty("relp.tls.truststorePath");
        relpTruststorePassword = propertiesReader.getStringProperty("relp.tls.truststorePassword");
        relpKeystorePassword = propertiesReader.getStringProperty("relp.tls.keystorePassword");
        relpProtocol = propertiesReader.getStringProperty("relp.tls.protocol");

        sslHandshakeTimeout = propertiesReader.getIntProperty("tls.handshakeTimeout");
    }

    public HttpTransport httpTransport() throws SSLException {
        final HttpTransport rv;
        if (!enabled) {
            rv = new HttpTransport(new StubSslContext(), sslHandshakeTimeout);
        }
        else {
            rv = new HttpTransport(serverSslContext(), sslHandshakeTimeout);
        }
        return rv;
    }

    public SslContext serverSslContext() throws SSLException {
        if (!enabled) {
            throw new SSLException(
                    "Cannot create an SslContext, TLS disabled via configuration value \"tls.enabled\"!"
            );
        }
        try {
            final SSLContext sslContext = SSLContext.getInstance(protocol);
            final KeyStore ks = KeyStore.getInstance("JKS");
            final KeyStore ts = KeyStore.getInstance("JKS");

            final File ksFile = new File(keystorePath);
            final File tsFile = new File(truststorePath);

            final KeyManagerFactory kmf;
            final TrustManagerFactory tmf;

            try (final FileInputStream ksFileIS = new FileInputStream(ksFile)) {
                try (final FileInputStream tsFileIS = new FileInputStream(tsFile)) {
                    ts.load(tsFileIS, truststorePassword.toCharArray());
                    tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                    tmf.init(ts);

                    ks.load(ksFileIS, keystorePassword.toCharArray());
                    kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                    kmf.init(ks, keystorePassword.toCharArray());
                    sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
                }
            }
            return SslContextBuilder.forServer(kmf).trustManager(tmf).clientAuth(ClientAuth.REQUIRE).build();
        }
        catch (
            final NoSuchAlgorithmException | KeyStoreException | CertificateException | UnrecoverableKeyException
                    | KeyManagementException | IOException e
        ) {
            throw new SSLException("Failed to initialize SSLContext!", e);
        }
    }

    public SSLContext clientSslContext() throws SSLException {
        try {
            SSLContext sslContext = SSLContext.getInstance(relpProtocol);
            KeyStore ks = KeyStore.getInstance("JKS");
            KeyStore ts = KeyStore.getInstance("JKS");

            File ksFile = new File(relpKeystorePath);
            File tsFile = new File(relpTruststorePath);

            try (FileInputStream ksFileIS = new FileInputStream(ksFile)) {
                try (FileInputStream tsFileIS = new FileInputStream(tsFile)) {
                    ts.load(tsFileIS, relpTruststorePassword.toCharArray());
                    TrustManagerFactory tmf = TrustManagerFactory
                            .getInstance(TrustManagerFactory.getDefaultAlgorithm());
                    tmf.init(ts);

                    ks.load(ksFileIS, relpKeystorePassword.toCharArray());
                    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                    kmf.init(ks, relpKeystorePassword.toCharArray());
                    sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
                }
            }
            return sslContext;
        }
        catch (
                NoSuchAlgorithmException | KeyStoreException | IOException | CertificateException
                | UnrecoverableKeyException | KeyManagementException e
        ) {
            throw new SSLException("Failed to initialize client SSLContext!", e);
        }
    }
}
