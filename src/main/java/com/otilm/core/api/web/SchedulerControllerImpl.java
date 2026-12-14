package com.otilm.core.api.web;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.SchedulerException;
import com.otilm.api.interfaces.core.web.SchedulerController;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.logging.enums.Module;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.scheduler.ScheduledJobDetailDto;
import com.otilm.api.model.core.scheduler.ScheduledJobHistoryResponseDto;
import com.otilm.api.model.core.scheduler.ScheduledJobsResponseDto;
import com.otilm.api.model.scheduler.UpdateScheduledJob;
import com.otilm.core.aop.AuditLogged;
import com.otilm.core.logging.LogResource;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.SchedulerExternalService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SchedulerControllerImpl implements SchedulerController {

    private SchedulerExternalService schedulerService;

    @Override
    @AuditLogged(module = Module.SCHEDULER, resource = Resource.SCHEDULED_JOB, operation = Operation.LIST)
    public ScheduledJobsResponseDto listScheduledJobs(final PaginationRequestDto pagination) {
        return schedulerService.listScheduledJobs(SecurityFilter.create(), pagination);
    }

    @Override
    @AuditLogged(module = Module.SCHEDULER, resource = Resource.SCHEDULED_JOB, operation = Operation.DETAIL)
    public ScheduledJobDetailDto getScheduledJobDetail(@LogResource(uuid = true) final String uuid)
            throws NotFoundException {
        return schedulerService.getScheduledJobDetail(uuid);
    }

    @Override
    @AuditLogged(module = Module.SCHEDULER, resource = Resource.SCHEDULED_JOB, operation = Operation.UPDATE)
    public ScheduledJobDetailDto updateScheduledJob(@LogResource(uuid = true) String uuid, UpdateScheduledJob request)
            throws NotFoundException, SchedulerException {
        return schedulerService.updateScheduledJob(uuid, request);
    }

    @Override
    @AuditLogged(module = Module.SCHEDULER, resource = Resource.SCHEDULED_JOB, operation = Operation.DELETE)
    public void deleteScheduledJob(@LogResource(uuid = true) final String uuid) throws NotFoundException {
        schedulerService.deleteScheduledJob(uuid);
    }

    @Override
    @AuditLogged(module = Module.SCHEDULER, resource = Resource.SCHEDULED_JOB, operation = Operation.HISTORY)
    public ScheduledJobHistoryResponseDto getScheduledJobHistory(final PaginationRequestDto pagination,
            @LogResource(uuid = true) String uuid) throws NotFoundException {
        return schedulerService.getScheduledJobHistory(SecurityFilter.create(), pagination, uuid);
    }

    @Override
    @AuditLogged(module = Module.SCHEDULER, resource = Resource.SCHEDULED_JOB, operation = Operation.ENABLE)
    public void enableScheduledJob(@LogResource(uuid = true) String uuid) throws SchedulerException, NotFoundException {
        schedulerService.enableScheduledJob(uuid);
    }

    @Override
    @AuditLogged(module = Module.SCHEDULER, resource = Resource.SCHEDULED_JOB, operation = Operation.DISABLE)
    public void disableScheduledJob(@LogResource(uuid = true) String uuid)
            throws SchedulerException, NotFoundException {
        schedulerService.disableScheduledJob(uuid);
    }

    // SETTERs

    @Autowired
    public void setSchedulerService(SchedulerExternalService schedulerService) {
        this.schedulerService = schedulerService;
    }
}
