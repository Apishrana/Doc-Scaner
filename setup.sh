
if [[ ! -f backend/.env ]] || \
   ! grep -q "^FIREBASE_CREDENTIALS=" backend/.env || \
   ! grep -q "^DEBUG=" backend/.env || \
   ! grep -q "^DATABASE_URL=" backend/.env || \
   ! grep -q "^SUPABASE_URL=" backend/.env || \
   ! grep -q "^SUPABASE_KEY=" backend/.env || \
   ! grep -q "^BACKEND_HOST=" backend/.env || \
   ! grep -q "^BACKEND_PORT=" backend/.env; then
cat > backend/.env <<EOF
# Supabase
SUPABASE_URL=Use Your Url from Supabase project
SUPABASE_KEY=Use Your Secret Key from Supabase project

# Database
DATABASE_URL=sqlite:///database.db

# Backend
BACKEND_HOST=0.0.0.0
BACKEND_PORT=8000

# File Encryption
ENCRYPTION_KEY=`python3 -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"`

# Auth
SECRET_KEY=`openssl rand -hex 32`
ALGORITHM=HS256
TOKEN_EXPIRATION_TIME_MINUTS=525600

# Firebase
FIREBASE_CREDENTIALS=Use Your firebase.json

DEBUG=True
EOF
    echo "backend/.env created/updated"
fi

if [[ ! -f frontend/.env ]] || \
   ! grep -q "^EXPO_PUBLIC_BACKEND_URL=" frontend/.env ; then
cat > frontend/.env <<EOF
EXPO_PUBLIC_BACKEND_URL=http://127.0.0.1:8000
EOF
    echo "frontend/.env created/updated"
fi


cd backend;
uv sync --extra worker;

cd ../;

cd frontend;
npm i;

