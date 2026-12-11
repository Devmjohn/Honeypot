from app import create_app

app = create_app()

if __name__ == '__main__':
    # Running in threaded mode to handle async background alerts if any delay occurs
    app.run(host='0.0.0.0', port=5000, threaded=True, debug=True)
# Admin fix