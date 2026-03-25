from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from flask_security import login_required
from flask_security.utils import login_user, logout_user
from .models import User
from . import db, user_datastore


auth = Blueprint('auth', __name__, url_prefix='/security')

@auth.route('/login')
def login():
    return render_template('security/login.html')

@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False
    
    #Consultamos si existe un usuario con ese email
    user=User.query.filter_by(email=email).first()
    
    #verificamos si existe el usuario
    if not user or not check_password_hash(user.password, password):
        current_app.logger.warning(f'Intento fallido de login: {email}')
        flash("El usuario y/o contraseña son incorrectos")
        return redirect(url_for('auth.login'))
    
    #creamos una sesion y logeamos a un usuario
    login_user(user, remember=remember)
    current_app.logger.info(f'Login exitoso: {user.email}')
    return redirect(url_for('main.profile'))

@auth.route('/register')
def register():
    return render_template('security/register.html')

@auth.route('/register', methods=['POST'])
def register_post():
    from flask import current_app
    email=request.form.get('email')
    name=request.form.get('name')
    password=request.form.get('password')
    
    #Consultamos que existe un usuario con ese email
    user = User.query.filter_by(email=email).first()
    if user:
        return redirect(url_for('auth.register'))

    #creamos un nuevo usuario
    user = user_datastore.create_user(
    name=name,
    email=email,
    password=generate_password_hash(password))

    user_datastore.add_role_to_user(user, 'end-user')
    

    db.session.commit()
    current_app.logger.info(f'Nuevo usuario registrado: {email}')

    return redirect(url_for('auth.login'))
    
@auth.route('/logout')
def logout():
    #Cerramos sesion
    logout_user()
    return redirect(url_for('main.index'))
    