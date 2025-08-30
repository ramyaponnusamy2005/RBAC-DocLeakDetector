from app import app, db, Document  # Adjust if needed

with app.app_context():
    num_deleted = Document.query.delete()
    db.session.commit()
    print(f"All document records cleared! Total deleted: {num_deleted}")
