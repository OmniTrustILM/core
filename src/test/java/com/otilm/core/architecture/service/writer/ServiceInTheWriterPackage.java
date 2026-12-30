package com.otilm.core.architecture.service.writer;

import org.springframework.stereotype.Service;

/** Sits in a writer package without the writer role; abstract, so component scanning passes over it. */
@Service
public abstract class ServiceInTheWriterPackage {
}
