from controllers.authController import getCurrentUser, loginController, signupController
from fastapi import Depends, Request
from fastapi.routing import APIRouter
from models.auth import LoginModal, SignupModal, UserPublic
from models.user import User
from sqlmodel import Session
from utils.db import getSession

authRouter = APIRouter(prefix="/auth", tags=["Auth"])


@authRouter.post("/login")
def login(
    userInput: LoginModal,
    request: Request,
    session: Session = Depends(getSession),  # noqa: B008
):
    return loginController(userInput, session, request.client.host if request.client else None)


@authRouter.post("/signup", response_model=UserPublic)
def signup(
    userInput: SignupModal,
    request: Request,
    session: Session = Depends(getSession),  # noqa: B008
):
    return signupController(userInput, session, request.client.host if request.client else None)


@authRouter.get("/me", response_model=UserPublic)
def me(user: User = Depends(getCurrentUser)):  # noqa: B008
    return UserPublic.model_validate(user)


