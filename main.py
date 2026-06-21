from fastapi import FastAPI
from database import create_tables
from routes.auth import router as auth_router
from routes.protected import router as protected_router

app = FastAPI(title="Auth API")

create_tables()

app.include_router(auth_router)
app.include_router(protected_router)