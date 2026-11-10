from controllers.authController import getCurrentUser, loginController, signupController
from fastapi import Depends
from fastapi.routing import APIRouter
from models.auth import LoginModal, SignupModal
from models.user import User
from sqlmodel import Session
from utils.db import getSession

authRouter = APIRouter(prefix="/auth", tags=["Auth"])


@authRouter.post("/login")
def login(userInput: LoginModal, session: Session = Depends(getSession)):  # noqa: B008
    return loginController(userInput, session)


@authRouter.post("/signup")
def signup(
    userInput: SignupModal, session: Session = Depends(getSession)  # noqa: B008
):
    return signupController(userInput, session)


@authRouter.get("/me")
def me(user: User = Depends(getCurrentUser)):  # noqa: B008
    return user


@authRouter.patch("/me")
def updateUsers(user: User = Depends(getCurrentUser)):  # noqa: B008
    return user
