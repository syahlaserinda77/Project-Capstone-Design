Django

admin panel
-
-

Django webapp
ada nya csrf berfungsi untuk mengatur 1 device 1 session tidak bisa satu device satu multitabs 2 session bersamaan, artinya :  
- localhost 8000 webapp dan admin tidak bisa di browser yg sama 
- untuk dua akun berbeda di akses pada browser yg sama dgn device yg sama == tidak bisa
- untuk dua akun berbeda di akses pada browser yg sama dgn device yg berbeda == bisa
 

tambahan redis di requirement.txt
fungsinya 
- untuk mengatur session 
- untuk menyimpan hasil scan sementara

cara makai nya didalam venv
pada root 
1.
# Update system
sudo apt update

# Install Redis
sudo apt install redis-server

# Start Redis service
sudo systemctl start redis-server

# Enable auto-start
sudo systemctl enable redis-server

# Test Redis
redis-cli ping

2. pip install -r requirement.txt (sudah ada redis nya)

redis ini sebenarnya untuk docker

fungsi redis
 Redis Features You'll Test:

Fast scan caching - Same scans return instantly
Session management - Multi-user support
Performance boost - 5-10x faster responses

note :
ketika merubah di dalam file root atau environtment untuk update ke docker
sebelum build atau menyalakan dengan docker compose 
lakuakn di didalam virtualenvirontement terlebih dahulu
python manage.py migrate
python manage.py collectstatic
