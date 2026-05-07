
from password_analyzer import generate_length_vs_time_graph
import os
os.makedirs('results', exist_ok=True)
print("Generating Password Length vs Cracking Time graph...")
generate_length_vs_time_graph()
print("Saved to results/length_vs_time.png")
