package com.otilm.core.test;

import com.otilm.core.service.impl.CertificateServiceImpl;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
@RequiredArgsConstructor
public class TestController {

    private final CertificateServiceImpl certificateService;

    @GetMapping("/test")
    public void testMethod() {
        System.out.println("Nejaky nesmysl");
        certificateService.handleExpiringCertificates();
    }
}
