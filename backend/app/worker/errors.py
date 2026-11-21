class WorkerError(Exception):
    """Safe, stage-labelled worker failure; messages must not contain document text."""

    def __init__(self, message: str, stage: str, permanent: bool = False):
        super().__init__(message)
        self.stage = stage
        self.permanent = permanent


class PermanentWorkerError(WorkerError):
    def __init__(self, message: str, stage: str):
        super().__init__(message, stage, permanent=True)


class RetryableWorkerError(WorkerError):
    def __init__(self, message: str, stage: str):
        super().__init__(message, stage, permanent=False)


class LeaseLostError(WorkerError):
    def __init__(self):
        super().__init__("Worker lease is no longer owned", "lease", permanent=False)
