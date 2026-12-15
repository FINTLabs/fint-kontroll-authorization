package no.fintlabs.opa;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;

@Configuration
public class RestTemplateOpaProvider {
    @Value("${fint.kontroll.opa.url}")
    private String opaUrl;

    @Bean
    public RestClient opaRestClient(RestClient.Builder builder) {
        return builder.baseUrl(opaUrl)
                .build();
    }
}
