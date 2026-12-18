# BUXDU Student System
Demo boshqaruv paneli va FastAPI backend.

## Frontend
`index.html` ni brauzerda oching. Hozirgi frontend mustaqil demo rejimida, 1 000 sun'iy talaba bilan ishlaydi.

## Backendni ishga tushirish
Python 3.11+:
```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```
API: http://127.0.0.1:8000/docs

Demo bazaga 1 000 sun'iy talaba kiritish:
```bash
curl -X POST http://127.0.0.1:8000/demo/seed
```

## MySQL 8
MySQL serverda `schema.sql` ni bajaring. Keyin `.env.example` ni `.env` qilib, DATABASE_URL ni quyidagicha sozlang:
`mysql+pymysql://USER:PASSWORD@HOST:3306/buxdu`
SECRET_KEY ni albatta tasodifiy uzun qiymatga almashtiring.

## API
- POST /auth/register, POST /auth/login, GET /auth/me
- GET/POST/PUT/DELETE /students
- GET /contracts, PUT /contracts/{student_id}
- GET/POST /grades
- GET/POST /attendance
- GET /dashboard
- POST /demo/seed

## Eslatma
Bu o'quv prototipi, BuxDUning rasmiy axborot tizimi emas. Demo talaba va to'lovlar sun'iy. Ishlab chiqarishga chiqarishdan oldin admin hisobini xavfsiz yaratish, rate limiting, audit log, domen bilan cheklangan CORS, backup, HTTPS, to'lov provayderlari va universitetning yozma ruxsati zarur. Demo seed endpoint faqat bo'sh bazaga ishlaydi.
