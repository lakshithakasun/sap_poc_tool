package org.sappoc.sap;

import org.sappoc.config.PocConfig;

import java.net.URI;
import java.net.http.*;
import java.time.Duration;

public class SapClient {

    public static HttpResponse<String> callSap(PocConfig cfg, String certValue) throws Exception {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(cfg.httpTimeoutSeconds))
                .build();

        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(cfg.sapUrl))
                .timeout(Duration.ofSeconds(cfg.httpTimeoutSeconds))
                .header(cfg.certHeaderName, certValue)
                .header("Accept", "application/json")
                .GET()
                .build();

        return client.send(req, HttpResponse.BodyHandlers.ofString());
    }
}
