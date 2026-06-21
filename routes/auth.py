from fastapi import APIRouter, HTTPException, status
from database import get_connection
from models.user import UserRegister, UserLogin, TokenResponse
from utils.hashing import hash_password, verify_password
from utils.jwt import create_access_token, create_refresh_token, verify_token

router = APIRouter(prefix="/auth", tags=["auth"])

@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(user: UserRegister):
    conn = get_connection()
    cursor = conn.cursor()

    existing = cursor.execute(
        "SELECT id FROM users WHERE email = ?", (user.email,)
    ).fetchone()

    if existing:
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )

    hashed = hash_password(user.password)
    cursor.execute(
        "INSERT INTO users (email, hashed_password) VALUES (?, ?)",
        (user.email, hashed)
    )
    conn.commit()
    conn.close()
    return {"message": "User registered successfully"}


@router.post("/login", response_model=TokenResponse)
def login(user: UserLogin):
    conn = get_connection()
    cursor = conn.cursor()

    db_user = cursor.execute(
        "SELECT * FROM users WHERE email = ?", (user.email,)
    ).fetchone()

    if not db_user or not verify_password(user.password, db_user["hashed_password"]):
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )

    access_token = create_access_token({"sub": str(db_user["id"])})
    refresh_token = create_refresh_token({"sub": str(db_user["id"])})

    cursor.execute(
        "INSERT INTO refresh_tokens (user_id, token) VALUES (?, ?)",
        (db_user["id"], refresh_token)
    )
    conn.commit()
    conn.close()

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }


@router.post("/refresh")
def refresh(payload: dict):
    token = payload.get("refresh_token")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Refresh token required"
        )

    try:
        data = verify_token(token, "refresh")
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token"
        )

    conn = get_connection()
    cursor = conn.cursor()

    stored = cursor.execute(
        "SELECT id FROM refresh_tokens WHERE token = ?", (token,)
    ).fetchone()

    if not stored:
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token not recognised"
        )

    access_token = create_access_token({"sub": data["sub"]})
    conn.close()
    return {"access_token": access_token, "token_type": "bearer"}


@router.post("/logout")
def logout(payload: dict):
    token = payload.get("refresh_token")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Refresh token required"
        )

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM refresh_tokens WHERE token = ?", (token,))
    conn.commit()
    conn.close()
    return {"message": "Logged out successfully"}