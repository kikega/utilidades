import csv
import os

def convert_csv_to_sql(csv_file_path, table_name, output_sql_path):
    """
    Convierte los datos de un archivo CSV a sentencias INSERT de PostgreSQL.

    Lee un archivo CSV, escapa los valores de texto para que sean seguros en SQL,
    y genera un archivo .sql con las sentencias INSERT correspondientes.

    Args:
        csv_file_path (str): La ruta al archivo CSV de entrada.
        table_name (str): El nombre de la tabla de PostgreSQL de destino.
        output_sql_path (str): La ruta donde se guardará el archivo .sql de salida.
    """
    try:
        # Abrir el archivo CSV de entrada para lectura
        with open(csv_file_path, 'r', newline='', encoding='utf-8') as csv_file:
            # Usar DictReader para leer el CSV como una lista de diccionarios
            # Esto usa la primera fila como cabecera para los nombres de columna
            reader = csv.DictReader(csv_file)
            
            # Obtener los nombres de las columnas desde la cabecera del CSV
            column_names = reader.fieldnames
            if not column_names:
                print(f"Error: No se pudieron encontrar las columnas en {csv_file_path}. Asegúrate de que tenga una cabecera.")
                return

            # Abrir el archivo SQL de salida para escritura
            with open(output_sql_path, 'w', encoding='utf-8') as sql_file:
                # Escribir un comentario inicial en el archivo SQL
                sql_file.write(f"-- Sentencias INSERT generadas desde {os.path.basename(csv_file_path)}\n")
                sql_file.write(f"-- Tabla de destino: {table_name}\n\n")

                # Iterar sobre cada fila en el archivo CSV
                for row in reader:
                    # Escapar las comillas simples en los valores de texto para evitar errores de SQL
                    # y rodear los valores de texto con comillas simples.
                    # Los valores numéricos se dejan como están.
                    values = []
                    for col in column_names:
                        value = row[col]
                        if value is None:
                            values.append("NULL")
                        # Si el valor es numérico, no lo rodeamos con comillas
                        elif value.isdigit():
                            values.append(value)
                        # Si es texto, escapamos comillas simples y lo rodeamos con comillas
                        else:
                            escaped_value = value.replace("'", "''")
                            values.append(f"'{escaped_value}'")
                    
                    # Unir los nombres de columna y los valores para formar la sentencia INSERT
                    columns_sql = ", ".join(f'"{col}"' for col in column_names)
                    values_sql = ", ".join(values)
                    
                    # Construir la sentencia INSERT completa
                    insert_statement = f"INSERT INTO {table_name} ({columns_sql}) VALUES ({values_sql});\n"
                    
                    # Escribir la sentencia en el archivo SQL
                    sql_file.write(insert_statement)

        print(f"¡Éxito! El archivo SQL ha sido creado en: {output_sql_path}")

    except FileNotFoundError:
        print(f"Error: El archivo {csv_file_path} no fue encontrado.")
    except Exception as e:
        print(f"Ha ocurrido un error inesperado: {e}")

if __name__ == '__main__':
    # Solicitar al usuario la ruta del archivo CSV de entrada
    input_csv_path = input("Por favor, introduce la ruta completa al archivo CSV: ")

    # Validar que la ruta no esté vacía
    if not input_csv_path.strip():
        print("Error: No se ha introducido ninguna ruta.")
    else:
        # Derivar el nombre de la tabla y el nombre del archivo de salida del nombre del archivo CSV
        # Ejemplo: de 'examen_tema.csv' se deriva la tabla 'examen_tema' y el sql 'examen_tema_inserts.sql'
        base_name = os.path.basename(input_csv_path)
        table_name, _ = os.path.splitext(base_name)
        output_sql_filename = f"{table_name}_inserts.sql"
        
        # Construir la ruta de salida en el mismo directorio que el CSV
        output_dir = os.path.dirname(input_csv_path)
        # Si el CSV está en el directorio actual, el dir estará vacío, así que usamos '.'
        if not output_dir:
            output_dir = '.'
        output_sql_path = os.path.join(output_dir, output_sql_filename)

        # Llamar a la función principal para realizar la conversión
        convert_csv_to_sql(input_csv_path, table_name, output_sql_path)
