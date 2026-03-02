package com.harshit.deeppacketinspection;

import com.harshit.deeppacketinspection.engine.DpiEngine;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class DeepPacketInspectionApplication {

    public static void main(String[] args) {
        SpringApplication.run(DeepPacketInspectionApplication.class, args);
    }

    /**
     * CLI entry point – processes a PCAP file through the DPI pipeline.
     * <p>
     * Usage: {@code java -jar app.jar <input.pcap> [output.pcap] [rules.txt]}
     * <p>
     * If no arguments are supplied the application starts normally as a web server.
     */
    @Bean
    CommandLineRunner dpiRunner() {
        return args -> {
            if (args.length == 0) {
                // No PCAP file specified – just start as a web application
                return;
            }

            String inputFile  = args[0];
            String outputFile = args.length > 1 ? args[1] : "output.pcap";
            String rulesFile  = args.length > 2 ? args[2] : "";

            DpiEngine.Config config = new DpiEngine.Config(
                    2,     // numLoadBalancers
                    2,     // fpsPerLb
                    10_000,// queueSize
                    rulesFile,
                    false  // verbose
            );

            DpiEngine engine = new DpiEngine(config);

            // Example: block an app before processing
            // engine.blockApp(AppType.FACEBOOK);
            // engine.blockDomain("*.tiktok.com");

            engine.processFile(inputFile, outputFile);
        };
    }
}

