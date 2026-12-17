import hashlib, os, secrets
from contextlib import asynccontextmanager
from datetime import date, time
from time import time as timestamp
from decimal import Decimal
from pathlib import Path
from typing import Annotated
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from pwdlib import PasswordHash
from sqlalchemy import (CheckConstraint, Column, Date, ForeignKey, Integer,
                        Numeric, String, Time, create_engine, select)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Session
DATABASE_URL = os.getenv('DATABASE_URL', 'sqlite:///./weekend.db')
engine = create_engine(DATABASE_URL, **(
    {'connect_args': {'check_same_thread': False}} if DATABASE_URL.startswith('sqlite') else {}
))
hasher = PasswordHash.recommended()
DUMMY_HASH = hasher.hash('dummy-password-for-timing')
COOKIE_SECURE = os.getenv('COOKIE_SECURE', 'false').lower() == 'true'
PAGE = Path(__file__).parent / 'index.html'
class Base(DeclarativeBase):
    pass
class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    username = Column(String(32), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
class LoginSession(Base):
    __tablename__ = 'sessions'
    token_hash = Column(String(64), primary_key=True)
    user_id = Column(ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    expires = Column(Integer, nullable=False)
class Plan(Base):
    __tablename__ = 'plans'
    __table_args__ = (CheckConstraint('budget >= 0'),)
    id = Column(Integer, primary_key=True)
    user_id = Column(ForeignKey('users.id'), nullable=False, index=True)
    title = Column(String(100), nullable=False)
    day = Column(Date, nullable=False)
    budget = Column(Numeric(10, 2), nullable=False)
class Event(Base):
    __tablename__ = 'events'
    __table_args__ = (CheckConstraint('cost >= 0'), CheckConstraint('end_time > start_time'))
    id = Column(Integer, primary_key=True)
    plan_id = Column(ForeignKey('plans.id', ondelete='CASCADE'), nullable=False, index=True)
    title = Column(String(100), nullable=False)
    place = Column(String(150), nullable=False)
    start_time = Column(Time, nullable=False)
    end_time = Column(Time, nullable=False)
    cost = Column(Numeric(10, 2), nullable=False)
Text = Annotated[str, Field(min_length=1, max_length=100)]
Money = Annotated[Decimal, Field(ge=0, le=99999999, max_digits=10, decimal_places=2)]
class Input(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra='forbid', allow_inf_nan=False)
class Credentials(Input):
    username: str = Field(min_length=3, max_length=32, pattern=r'^[a-zA-Z0-9_]+$')
    password: str = Field(min_length=8, max_length=128)
class PlanInput(Input):
    title: Text
    day: date
    budget: Money
class EventInput(Input):
    title: Text
    place: str = Field(min_length=1, max_length=150)
    start_time: time
    end_time: time
    cost: Money
    @model_validator(mode='after')
    def check_time(self):
        if any(t.tzinfo or t.second or t.microsecond for t in (self.start_time, self.end_time)):
            raise ValueError('Укажите время в формате ЧЧ:ММ, без часового пояса и секунд')
        if self.end_time <= self.start_time:
            raise ValueError('Окончание должно быть позже начала в пределах одного дня')
        return self
@asynccontextmanager
async def lifespan(app):
    Base.metadata.create_all(engine)
    yield
app = FastAPI(title='Идеальный выходной', lifespan=lifespan)
@app.exception_handler(RequestValidationError)
async def invalid_input(request, exc):
    return JSONResponse(status_code=422, content={'detail': 'Проверьте поля: текст не должен быть пустым, суммы — отрицательными. Логин: 3–32 латинских буквы, цифры или _. Пароль: 8–128 символов. Время окончания должно быть позже начала.'})
def db_session():
    with Session(engine) as db:
        yield db
DB = Annotated[Session, Depends(db_session)]
def token_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()
def current_user(request: Request, db: DB):
    token = request.cookies.get('session', '')
    session = db.get(LoginSession, token_hash(token)) if token else None
    if not session or session.expires <= int(timestamp()):
        raise HTTPException(401, 'Войдите в аккаунт')
    return db.get(User, session.user_id)
USER = Annotated[User, Depends(current_user)]
def save(db, item, data):
    for key, value in data.model_dump().items():
        setattr(item, key, value)
    db.add(item)
    db.commit()
    return item
def own_plan(plan_id, user, db):
    plan = db.scalar(select(Plan).where(Plan.id == plan_id, Plan.user_id == user.id).with_for_update())
    if not plan:
        raise HTTPException(404, 'План не найден')
    return plan
def plan_data(plan, db):
    events = db.scalars(select(Event).where(Event.plan_id == plan.id).order_by(Event.start_time)).all()
    total = sum((e.cost for e in events), Decimal('0'))
    return {'id': plan.id, 'title': plan.title, 'day': plan.day, 'budget': plan.budget,
            'total': total, 'remaining': plan.budget - total,
            'events': [{'id': e.id, 'title': e.title, 'place': e.place,
                        'start_time': e.start_time.strftime('%H:%M'),
                        'end_time': e.end_time.strftime('%H:%M'), 'cost': e.cost} for e in events]}
@app.get('/')
def index():
    return FileResponse(PAGE)
@app.post('/api/register', status_code=201)
def register(data: Credentials, db: DB):
    db.add(User(username=data.username.lower(), password_hash=hasher.hash(data.password)))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, 'Такой логин уже занят')
    return {'message': 'Аккаунт создан. Теперь войдите.'}
@app.post('/api/login')
def login(data: Credentials, response: Response, request: Request, db: DB):
    user = db.scalar(select(User).where(User.username == data.username.lower()))
    valid = hasher.verify(data.password, user.password_hash if user else DUMMY_HASH)
    if not user or not valid:
        raise HTTPException(401, 'Неверный логин или пароль')
    now = int(timestamp())
    db.query(LoginSession).filter((LoginSession.expires <= now) | (LoginSession.token_hash == token_hash(request.cookies.get('session', '')))).delete()
    token = secrets.token_urlsafe(32)
    db.add(LoginSession(token_hash=token_hash(token), user_id=user.id, expires=now + 86400))
    db.commit()
    response.set_cookie('session', token, httponly=True, secure=COOKIE_SECURE or request.headers.get('x-forwarded-proto') == 'https', samesite='strict', max_age=86400)
    return {'username': user.username}
@app.post('/api/logout')
def logout(request: Request, response: Response, db: DB):
    db.query(LoginSession).filter_by(token_hash=token_hash(request.cookies.get('session', ''))).delete()
    db.commit()
    response.delete_cookie('session', secure=COOKIE_SECURE or request.headers.get('x-forwarded-proto') == 'https', httponly=True, samesite='strict')
    return {'message': 'Вы вышли'}
@app.get('/api/me')
def me(user: USER):
    return {'username': user.username}
@app.get('/api/plans')
def plans(db: DB, user: USER):
    return [plan_data(p, db) for p in db.scalars(select(Plan).where(Plan.user_id == user.id).order_by(Plan.day, Plan.id))]
@app.post('/api/plans', status_code=201)
def create_plan(data: PlanInput, db: DB, user: USER):
    return plan_data(save(db, Plan(user_id=user.id), data), db)
@app.put('/api/plans/{plan_id}')
def update_plan(plan_id: int, data: PlanInput, db: DB, user: USER):
    return plan_data(save(db, own_plan(plan_id, user, db), data), db)
@app.delete('/api/plans/{plan_id}', status_code=204)
def delete_plan(plan_id: int, db: DB, user: USER):
    plan = own_plan(plan_id, user, db)
    db.query(Event).filter(Event.plan_id == plan.id).delete()
    db.delete(plan)
    db.commit()
def save_event(plan_id, data, user, db, event_id=None):
    own_plan(plan_id, user, db)
    event = db.get(Event, event_id) if event_id else Event(plan_id=plan_id)
    if not event or event.plan_id != plan_id:
        raise HTTPException(404, 'Мероприятие не найдено')
    overlap = select(Event).where(Event.plan_id == plan_id, Event.start_time < data.end_time,
                                  Event.end_time > data.start_time)
    if event_id:
        overlap = overlap.where(Event.id != event_id)
    if db.scalar(overlap):
        raise HTTPException(409, 'В это время уже запланировано другое мероприятие')
    return {'id': save(db, event, data).id}
@app.post('/api/plans/{plan_id}/events', status_code=201)
def create_event(plan_id: int, data: EventInput, db: DB, user: USER):
    return save_event(plan_id, data, user, db)
@app.put('/api/plans/{plan_id}/events/{event_id}')
def update_event(plan_id: int, event_id: int, data: EventInput, db: DB, user: USER):
    return save_event(plan_id, data, user, db, event_id)
@app.delete('/api/plans/{plan_id}/events/{event_id}', status_code=204)
def delete_event(plan_id: int, event_id: int, db: DB, user: USER):
    own_plan(plan_id, user, db)
    event = db.get(Event, event_id)
    if not event or event.plan_id != plan_id:
        raise HTTPException(404, 'Мероприятие не найдено')
    db.delete(event)
    db.commit()
