from fastapi import Request, status
from fastapi.responses import JSONResponse

class CyberSevAPIException(Exception):
    def __init__(self, message: str, status_code: int = status.HTTP_400_BAD_REQUEST, error_code: str = "INVALID_INPUT"):
        self.message = message
        self.status_code = status_code
        self.error_code = error_code

async def cybersev_exception_handler(request: Request, exc: CyberSevAPIException):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.error_code,
                "message": exc.message
            }
        }
    )

async def generic_exception_handler(request: Request, exc: Exception):
    # Returns sanitized error payload without revealing internal stack traces or filesystem paths
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": {
                "code": "INTERNAL_SERVER_ERROR",
                "message": "An unexpected server error occurred. Please check input parameter specifications."
            }
        }
    )
