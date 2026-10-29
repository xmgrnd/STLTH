from livereload import Server
from app import create_app

# Initialize Flask application instance
app = create_app()

# Force Jinja2 to reload templates on every request
app.config['TEMPLATES_AUTO_RELOAD'] = True
app.jinja_env.auto_reload = True

# Create livereload server wrapper
server = Server(app.wsgi_app)

# Watch templates, static files, and backend python modules
server.watch('app/templates/*.*')
server.watch('app/static/*/*.*')
server.watch('app/*.py')

if __name__ == '__main__':
    # Serve on loopback interface with active live-reload socket
    server.serve(host='127.0.0.1', port=8085, debug=True)